import { AwsClient } from 'aws4fetch';
import { Redis } from '@upstash/redis';

export const config = {
  runtime: 'edge',
};

const redis = Redis.fromEnv();

function getConfig() {
  const backends = JSON.parse(process.env.HF_BACKENDS || '[]');
  const backendMap = new Map(backends.map((b) => [b.id, b]));
  const writableBackends = backends.filter((b) => !b.readonly);

  return {
    virtualBucket: process.env.VIRTUAL_BUCKET_NAME || 'my-bucket',
    proxyAk: process.env.PROXY_ACCESS_KEY || 'admin',
    proxySk: process.env.PROXY_SECRET_KEY || '12345678',
    endpointDomain: (process.env.S3_ENDPOINT_DOMAIN || '').toLowerCase(),
    publicDomain: (process.env.PUBLIC_DOMAIN || '').toLowerCase(),
    cacheMaxAge: parseInt(process.env.PUBLIC_CACHE_MAX_AGE || '2592000', 10),
    backends,
    backendMap,
    writableBackends,
  };
}

// 解析域名与路径：公开域名直接映射到虚拟桶，Endpoint 支持双模式
function parseIncomingTarget(url, cfg) {
  const host = url.hostname.toLowerCase();

  const isEndpointDomain =
    cfg.endpointDomain && (host === cfg.endpointDomain || host.endsWith(`.${cfg.endpointDomain}`));

  const isPublicDomain =
    !isEndpointDomain &&
    cfg.publicDomain &&
    (host === cfg.publicDomain || host.endsWith(`.${cfg.publicDomain}`));

  let bucket = '';
  let objectPath = url.pathname;

  if (isPublicDomain) {
    // 公开域名直接绑定到虚拟桶：https://shota.indevs.in/<文件>
    bucket = cfg.virtualBucket;
    objectPath = url.pathname;
  } else if (isEndpointDomain) {
    if (host !== cfg.endpointDomain && host.endsWith(`.${cfg.endpointDomain}`)) {
      // 虚拟主机模式：https://upload.s3.shota.indevs.in/<文件>
      bucket = host.slice(0, -(cfg.endpointDomain.length + 1));
      objectPath = url.pathname;
    } else {
      // 路径模式：https://s3.shota.indevs.in/upload/<文件>
      const parts = url.pathname.split('/').filter(Boolean);
      bucket = parts[0] || '';
      objectPath = '/' + parts.slice(1).join('/');
    }
  }

  const objectKey = objectPath.replace(/^\/+/, '');
  return { isPublicDomain, isEndpointDomain, bucket, objectPath, objectKey };
}

// 验证客户端发往代理的 AWS SigV4 签名（接受任意 Region）
async function verifyClientSigV4(request, url, proxyAk, proxySk) {
  const authHeader = request.headers.get('Authorization') || '';
  const match = authHeader.match(
    /AWS4-HMAC-SHA256\s+Credential=([^/]+)\/(\d{8})\/([^/]+)\/([^/]+)\/aws4_request,\s*SignedHeaders=([^,]+),\s*Signature=([a-f0-9]{64})/
  );
  if (!match) return false;

  const [, clientAk, dateStamp, clientRegion, service, signedHeadersStr, clientSignature] = match;
  if (clientAk !== proxyAk || service !== 's3') return false;

  const amzDate = request.headers.get('x-amz-date');
  if (!amzDate) return false;

  const signedHeaders = signedHeadersStr.split(';');
  const canonicalHeaders = signedHeaders
    .map((h) => `${h.toLowerCase()}:${(request.headers.get(h) || '').trim().replace(/\s+/g, ' ')}\n`)
    .join('');

  const queryParams = Array.from(url.searchParams.entries())
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join('&');

  const payloadHash = request.headers.get('x-amz-content-sha256') || 'UNSIGNED-PAYLOAD';
  const canonicalRequest = [
    request.method.toUpperCase(),
    url.pathname,
    queryParams,
    canonicalHeaders,
    signedHeadersStr,
    payloadHash,
  ].join('\n');

  const encoder = new TextEncoder();
  const sha256Hex = async (msg) => {
    const buf = await crypto.subtle.digest('SHA-256', typeof msg === 'string' ? encoder.encode(msg) : msg);
    return Array.from(new Uint8Array(buf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  };
  const hmacRaw = async (key, msg) => {
    const cryptoKey = await crypto.subtle.importKey(
      'raw',
      typeof key === 'string' ? encoder.encode(key) : key,
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign']
    );
    return crypto.subtle.sign('HMAC', cryptoKey, encoder.encode(msg));
  };

  const scope = `${dateStamp}/${clientRegion}/${service}/aws4_request`;
  const stringToSign = ['AWS4-HMAC-SHA256', amzDate, scope, await sha256Hex(canonicalRequest)].join('\n');

  const kDate = await hmacRaw(`AWS4${proxySk}`, dateStamp);
  const kRegion = await hmacRaw(kDate, clientRegion);
  const kService = await hmacRaw(kRegion, service);
  const kSigning = await hmacRaw(kService, 'aws4_request');

  const expectedSigBuf = await hmacRaw(kSigning, stringToSign);
  const expectedSig = Array.from(new Uint8Array(expectedSigBuf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');

  return expectedSig === clientSignature;
}

// 向指定的 HF 后端桶转发重签请求（严格白名单过滤请求头，彻底杜绝 SignatureDoesNotMatch）
async function forwardToHfBackend(request, url, backend, objectKey) {
  const aws = new AwsClient({
    accessKeyId: backend.ak,
    secretAccessKey: backend.sk,
    service: 's3',
    region: 'us-east-1',
  });

  const cleanPath = objectKey ? `/${objectKey}` : '';
  const targetUrl = `https://${backend.namespace}.s3.hf.co/${backend.bucket}${cleanPath}${url.search}`;

  // 白名单过滤：只保留 S3 协议必须的纯净业务头，防止浏览器/CF 自动注入的头干扰 SigV4 签名
  const ALLOWED_HEADERS = [
    'content-type',
    'content-length',
    'content-disposition',
    'range',
    'if-none-match',
    'if-modified-since',
  ];

  const forwardHeaders = new Headers();
  for (const h of ALLOWED_HEADERS) {
    const val = request.headers.get(h);
    if (val) forwardHeaders.set(h, val);
  }
  forwardHeaders.set('x-amz-content-sha256', 'UNSIGNED-PAYLOAD');

  const signedReq = await aws.sign(targetUrl, {
    method: request.method,
    headers: forwardHeaders,
    body: request.method === 'GET' || request.method === 'HEAD' ? undefined : request.body,
    duplex: 'half',
  });

  return fetch(signedReq);
}

// 基于 Redis 元数据索引直接生成 ListObjectsV2 XML
async function handleListObjectsV2(url, virtualBucket) {
  const prefix = url.searchParams.get('prefix') || '';
  const delimiter = url.searchParams.get('delimiter') || '';
  const maxKeys = Math.min(parseInt(url.searchParams.get('max-keys') || '1000', 10), 1000);

  const allFiles = (await redis.hgetall(`bucket:${virtualBucket}:files`)) || {};
  const keys = Object.keys(allFiles)
    .filter((k) => k.startsWith(prefix))
    .sort();

  const contents = [];
  const commonPrefixes = new Set();

  for (const key of keys) {
    if (contents.length + commonPrefixes.size >= maxKeys) break;
    const rest = key.slice(prefix.length);
    if (delimiter && rest.includes(delimiter)) {
      const folder = prefix + rest.slice(0, rest.indexOf(delimiter) + delimiter.length);
      commonPrefixes.add(folder);
    } else {
      const meta = typeof allFiles[key] === 'string' ? JSON.parse(allFiles[key]) : allFiles[key];
      contents.push({
        key,
        size: meta.size || 0,
        lastModified: meta.lastModified || new Date().toISOString(),
        etag: meta.etag || '"00000000000000000000000000000000"',
      });
    }
  }

  const escapeXml = (str) =>
    str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

  const contentsXml = contents
    .map(
      (item) => `
  <Contents>
    <Key>${escapeXml(item.key)}</Key>
    <LastModified>${item.lastModified}</LastModified>
    <ETag>${escapeXml(item.etag)}</ETag>
    <Size>${item.size}</Size>
    <StorageClass>STANDARD</StorageClass>
  </Contents>`
    )
    .join('');

  const prefixesXml = Array.from(commonPrefixes)
    .map((p) => `<CommonPrefixes><Prefix>${escapeXml(p)}</Prefix></CommonPrefixes>`)
    .join('');

  const xml = `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>${escapeXml(virtualBucket)}</Name>
  <Prefix>${escapeXml(prefix)}</Prefix>
  <KeyCount>${contents.length + commonPrefixes.size}</KeyCount>
  <MaxKeys>${maxKeys}</MaxKeys>
  <IsTruncated>false</IsTruncated>${contentsXml}${prefixesXml}
</ListBucketResult>`;

  return new Response(xml, {
    status: 200,
    headers: { 'Content-Type': 'application/xml' },
  });
}

export default async function handler(request) {
  const cfg = getConfig();
  if (!cfg.backends.length) {
    return new Response('No HF_BACKENDS configured', { status: 500 });
  }

  const url = new URL(request.url);
  const method = request.method.toUpperCase();

  if (method === 'OPTIONS') {
    return withResponseHeaders(new Response(null, { status: 204 }), false, 0);
  }

  const { isPublicDomain, bucket, objectKey } = parseIncomingTarget(url, cfg);
  const redisHashKey = `bucket:${cfg.virtualBucket}:files`;

  if (isPublicDomain && method !== 'GET' && method !== 'HEAD') {
    return new Response('Method Not Allowed on Public Domain', { status: 405 });
  }

  if (!bucket && method === 'GET') {
    const isAuthed = await verifyClientSigV4(request, url, cfg.proxyAk, cfg.proxySk);
    if (!isAuthed) return new Response('AccessDenied', { status: 403 });

    const xml = `<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Buckets><Bucket><Name>${cfg.virtualBucket}</Name><CreationDate>2026-01-01T00:00:00.000Z</CreationDate></Bucket></Buckets>
</ListAllMyBucketsResult>`;
    return new Response(xml, { status: 200, headers: { 'Content-Type': 'application/xml' } });
  }

  if (bucket !== cfg.virtualBucket) {
    return new Response('NoSuchBucket', { status: 404 });
  }

  const isRead = method === 'GET' || method === 'HEAD';

  if (!isRead) {
    const isAuthed = await verifyClientSigV4(request, url, cfg.proxyAk, cfg.proxySk);
    if (!isAuthed) {
      return new Response('SignatureDoesNotMatch / AccessDenied', { status: 403 });
    }
  }

  if (method === 'GET' && (!objectKey || url.searchParams.has('list-type'))) {
    if (isPublicDomain) {
      return new Response('AccessDenied: Listing disabled on public domain', { status: 403 });
    }
    const isAuthed = await verifyClientSigV4(request, url, cfg.proxyAk, cfg.proxySk);
    if (!isAuthed) return new Response('AccessDenied', { status: 403 });

    return handleListObjectsV2(url, cfg.virtualBucket);
  }

  if (isRead) {
    const rawMeta = await redis.hget(redisHashKey, objectKey);
    if (!rawMeta) {
      return new Response('NoSuchKey', { status: 404 });
    }
    const meta = typeof rawMeta === 'string' ? JSON.parse(rawMeta) : rawMeta;
    const backend = cfg.backendMap.get(meta.backendId);
    if (!backend) {
      return new Response('BackendBucketOffline', { status: 502 });
    }

    const res = await forwardToHfBackend(request, url, backend, objectKey);
    return withResponseHeaders(res, isPublicDomain && (res.status === 200 || res.status === 206), cfg.cacheMaxAge);
  }

  if (method === 'DELETE') {
    const rawMeta = await redis.hget(redisHashKey, objectKey);
    if (!rawMeta) {
      return new Response(null, { status: 204 });
    }
    const meta = typeof rawMeta === 'string' ? JSON.parse(rawMeta) : rawMeta;
    const backend = cfg.backendMap.get(meta.backendId);

    if (backend) {
      const delRes = await forwardToHfBackend(request, url, backend, objectKey);
      if (!delRes.ok && delRes.status !== 404) {
        return withResponseHeaders(delRes, false, 0);
      }
    }
    await redis.hdel(redisHashKey, objectKey);
    return withResponseHeaders(new Response(null, { status: 204 }), false, 0);
  }

  let targetBackend = null;
  const existingRaw = await redis.hget(redisHashKey, objectKey);
  if (existingRaw) {
    const existingMeta = typeof existingRaw === 'string' ? JSON.parse(existingRaw) : existingRaw;
    targetBackend = cfg.backendMap.get(existingMeta.backendId);
  }

  if (!targetBackend) {
    if (!cfg.writableBackends.length) {
      return new Response('NoWritableBackendsAvailable', { status: 507 });
    }
    const seq = await redis.incr(`bucket:${cfg.virtualBucket}:rr_seq`);
    targetBackend = cfg.writableBackends[seq % cfg.writableBackends.length];

    if (method === 'POST' && url.searchParams.has('uploads')) {
      await redis.hset(redisHashKey, {
        [objectKey]: JSON.stringify({
          backendId: targetBackend.id,
          size: 0,
          lastModified: new Date().toISOString(),
          pendingMultipart: true,
        }),
      });
    }
  }

  const uploadRes = await forwardToHfBackend(request, url, targetBackend, objectKey);

  const isPartUpload = method === 'PUT' && url.searchParams.has('partNumber');
  const isMultipartInit = method === 'POST' && url.searchParams.has('uploads');

  if (uploadRes.ok && !isPartUpload && !isMultipartInit) {
    const contentLength = parseInt(request.headers.get('content-length') || '0', 10);
    const etag = uploadRes.headers.get('etag') || `"${Date.now()}"`;
    await redis.hset(redisHashKey, {
      [objectKey]: JSON.stringify({
        backendId: targetBackend.id,
        size: contentLength,
        etag,
        lastModified: new Date().toISOString(),
      }),
    });
  }

  return withResponseHeaders(uploadRes, false, 0);
}

function withResponseHeaders(response, enablePublicCache, maxAge) {
  const headers = new Headers(response.headers);
  headers.set('Access-Control-Allow-Origin', '*');
  headers.set('Access-Control-Allow-Methods', 'GET, HEAD, PUT, POST, DELETE, OPTIONS');

  if (enablePublicCache) {
    headers.set('Cache-Control', `public, max-age=86400, s-maxage=${maxAge}`);
    headers.set('CDN-Cache-Control', `public, max-age=${maxAge}`);
  } else {
    headers.set('Cache-Control', 'no-store');
  }

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}
