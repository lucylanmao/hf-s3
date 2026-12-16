import { AwsClient } from 'aws4fetch';

export const config = {
  runtime: 'edge',
};

function getConfig() {
  // 兼容 [{"namespace":"user1","bucket":"b1","ak":"HFAK_1","sk":"sk1"}]（保留多余字段也不影响）
  const backends = JSON.parse(process.env.HF_BACKENDS || '[]');
  return {
    virtualBucket: (process.env.VIRTUAL_BUCKET_NAME || 'my-bucket').trim(),
    proxyAk: (process.env.PROXY_ACCESS_KEY || 'admin').trim(),
    proxySk: (process.env.PROXY_SECRET_KEY || '12345678').trim(),
    endpointDomain: (process.env.S3_ENDPOINT_DOMAIN || '').trim().toLowerCase(),
    publicDomain: (process.env.PUBLIC_DOMAIN || '').trim().toLowerCase(),
    cacheMaxAge: parseInt(process.env.PUBLIC_CACHE_MAX_AGE || '2592000', 10), // 默认 CF 缓存 30 天
    backends,
  };
}

// 确定性哈希：相同文件路径固定映射到同一个后端 HF 桶
async function pickBackendIndex(objectKey, total) {
  if (total <= 1) return 0;
  const data = new TextEncoder().encode(objectKey);
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  const view = new DataView(hashBuffer);
  return view.getUint32(0) % total;
}

// 解析域名与路径
function parseIncomingTarget(url, cfg) {
  const host = url.hostname.toLowerCase();

  // 1. 优先判定 S3 Endpoint（防止 s3.shota.indevs.in 被公开主域名后缀匹配吞掉）
  const isEndpointDomain =
    cfg.endpointDomain && (host === cfg.endpointDomain || host.endsWith(`.${cfg.endpointDomain}`));

  // 2. 判定公开访问域名
  const isPublicDomain =
    !isEndpointDomain &&
    cfg.publicDomain &&
    (host === cfg.publicDomain || host.endsWith(`.${cfg.publicDomain}`));

  let bucket = '';
  let objectPath = url.pathname;

  if (isPublicDomain) {
    // 公开域名直接绑定到虚拟桶：shota.indevs.in/{文件}
    bucket = cfg.virtualBucket;
    objectPath = url.pathname;
  } else if (isEndpointDomain && host !== cfg.endpointDomain && host.endsWith(`.${cfg.endpointDomain}`)) {
    // 虚拟主机模式：{桶名}.s3.shota.indevs.in/{文件}
    bucket = host.slice(0, -(cfg.endpointDomain.length + 1));
    objectPath = url.pathname;
  } else {
    // 路径模式：s3.shota.indevs.in/{桶名}/{文件}
    const parts = url.pathname.split('/').filter(Boolean);
    bucket = parts[0] || '';
    objectPath = '/' + parts.slice(1).join('/');
  }

  const objectKey = objectPath.replace(/^\/+/, '');
  return { isPublicDomain, isEndpointDomain, bucket, objectPath, objectKey };
}

function awsUriEncode(str) {
  return encodeURIComponent(str).replace(
    /[!'()*]/g,
    (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase()
  );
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
    .map((h) => {
      const lower = h.toLowerCase();
      const val = lower === 'host' ? request.headers.get('host') || url.host : request.headers.get(lower) || '';
      return `${lower}:${val.trim().replace(/\s+/g, ' ')}\n`;
    })
    .join('');

  const canonicalUri = url.pathname
    .split('/')
    .map((seg) => {
      try {
        return awsUriEncode(decodeURIComponent(seg));
      } catch {
        return seg;
      }
    })
    .join('/');

  const queryParams = Array.from(url.searchParams.entries())
    .map(([k, v]) => [awsUriEncode(k), awsUriEncode(v)])
    .sort(([ak, av], [bk, bv]) => (ak < bk ? -1 : ak > bk ? 1 : av < bv ? -1 : av > bv ? 1 : 0))
    .map(([k, v]) => `${k}=${v}`)
    .join('&');

  const payloadHash = request.headers.get('x-amz-content-sha256') || 'UNSIGNED-PAYLOAD';
  const canonicalRequest = [
    request.method.toUpperCase(),
    canonicalUri,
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

// 向指定的 HF 后端桶转发重签请求（严格白名单过滤请求头，杜绝 SignatureDoesNotMatch）
async function forwardToHfBackend(request, url, backend, objectKey, isPublicDomain) {
  const aws = new AwsClient({
    accessKeyId: backend.ak,
    secretAccessKey: backend.sk,
    service: 's3',
    region: 'us-east-1',
  });

  const method = request.method.toUpperCase();
  const isRead = method === 'GET' || method === 'HEAD';
  const cleanPath = objectKey ? `/${objectKey}` : '';
  // 公开域名忽略查询参数（防止 ?v=1 穿透或干扰 S3 签名）；Endpoint 保留查询参数以支持分片上传
  const search = isPublicDomain ? '' : url.search;
  const targetUrl = `https://${backend.namespace}.s3.hf.co/${backend.bucket}${cleanPath}${search}`;

  // 按读写类型白名单保留纯净业务头，防止浏览器/CF 自动注入的 accept-encoding 等头破坏签名
  const allowedHeaders = isRead
    ? ['range', 'if-none-match', 'if-modified-since']
    : ['content-type', 'content-length', 'content-disposition', 'content-encoding', 'cache-control'];

  const forwardHeaders = new Headers();
  for (const h of allowedHeaders) {
    const val = request.headers.get(h);
    if (val) forwardHeaders.set(h, val);
  }
  forwardHeaders.set('x-amz-content-sha256', 'UNSIGNED-PAYLOAD');

  const signOptions = {
    method,
    headers: forwardHeaders,
  };
  if (!isRead && method !== 'DELETE') {
    signOptions.body = request.body;
    signOptions.duplex = 'half';
  }

  const signedReq = await aws.sign(targetUrl, signOptions);
  return fetch(signedReq);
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

  // 1. 公开域名严禁写操作，且禁止直接访问空根路径
  if (isPublicDomain) {
    if (method !== 'GET' && method !== 'HEAD') {
      return new Response('Method Not Allowed on Public Domain', { status: 405 });
    }
    if (!objectKey) {
      return new Response('AccessDenied', { status: 403 });
    }
  }

  // 2. 处理 S3 客户端根目录 ListBuckets (GET /)
  if (!bucket && method === 'GET') {
    const isAuthed = await verifyClientSigV4(request, url, cfg.proxyAk, cfg.proxySk);
    if (!isAuthed) return new Response('AccessDenied', { status: 403 });

    const xml = `<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Buckets><Bucket><Name>${cfg.virtualBucket}</Name><CreationDate>2026-01-01T00:00:00.000Z</CreationDate></Bucket></Buckets>
</ListAllMyBucketsResult>`;
    return new Response(xml, { status: 200, headers: { 'Content-Type': 'application/xml' } });
  }

  // 3. 校验虚拟桶名
  if (bucket !== cfg.virtualBucket) {
    return new Response('NoSuchBucket', { status: 404 });
  }

  const isRead = method === 'GET' || method === 'HEAD';

  // 4. 桶级元数据与空列表兜底（避免 Rclone / PicGo 等客户端因 HF 不支持列目录而报错）
  if (!objectKey) {
    const isAuthed = await verifyClientSigV4(request, url, cfg.proxyAk, cfg.proxySk);
    if (!isAuthed) return new Response('AccessDenied', { status: 403 });

    if (method === 'HEAD') {
      return new Response(null, { status: 200 });
    }
    if (method === 'GET' && url.searchParams.has('location')) {
      const locXml = `<?xml version="1.0" encoding="UTF-8"?><LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">us-east-1</LocationConstraint>`;
      return new Response(locXml, { status: 200, headers: { 'Content-Type': 'application/xml' } });
    }
    if (method === 'GET') {
      const emptyListXml = `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>${cfg.virtualBucket}</Name>
  <Prefix></Prefix>
  <KeyCount>0</KeyCount>
  <MaxKeys>1000</MaxKeys>
  <IsTruncated>false</IsTruncated>
</ListBucketResult>`;
      return new Response(emptyListXml, { status: 200, headers: { 'Content-Type': 'application/xml' } });
    }
  }

  // 5. 写操作（PUT / POST / DELETE）校验自定义代理 AK/SK
  if (!isRead) {
    const isAuthed = await verifyClientSigV4(request, url, cfg.proxyAk, cfg.proxySk);
    if (!isAuthed) {
      return new Response('SignatureDoesNotMatch / AccessDenied', { status: 403 });
    }
  }

  // 6. 确定性哈希路由到对应 HF 桶
  const primaryIdx = await pickBackendIndex(objectKey, cfg.backends.length);
  const primaryRes = await forwardToHfBackend(request, url, cfg.backends[primaryIdx], objectKey, isPublicDomain);

  // 读取兜底：若配置了多桶且主桶 404，顺次探测其余桶
  if (isRead && primaryRes.status === 404 && cfg.backends.length > 1) {
    for (let i = 0; i < cfg.backends.length; i++) {
      if (i === primaryIdx) continue;
      const fallbackRes = await forwardToHfBackend(request, url, cfg.backends[i], objectKey, isPublicDomain);
      if (fallbackRes.ok) {
        return withResponseHeaders(fallbackRes, isPublicDomain, cfg.cacheMaxAge);
      }
    }
  }

  return withResponseHeaders(
    primaryRes,
    isPublicDomain && (primaryRes.status === 200 || primaryRes.status === 206),
    cfg.cacheMaxAge
  );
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
