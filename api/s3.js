import { AwsClient } from 'aws4fetch';

export const config = {
  runtime: 'edge',
};

// 从环境变量加载配置
function getConfig() {
  // 格式示例: [{"namespace":"user1","bucket":"hf-b1","ak":"HFAK_1","sk":"sk1"},{"namespace":"user2","bucket":"hf-b2","ak":"HFAK_2","sk":"sk2"}]
  const backends = JSON.parse(process.env.HF_BACKENDS || '[]');
  return {
    virtualBucket: process.env.VIRTUAL_BUCKET_NAME || 'my-bucket', // 对外暴露的自定义桶名
    proxyAk: process.env.PROXY_ACCESS_KEY || 'admin',              // 自定义代理 AK
    proxySk: process.env.PROXY_SECRET_KEY || '12345678',           // 自定义代理 SK
    endpointDomain: (process.env.S3_ENDPOINT_DOMAIN || '').toLowerCase(), // 自定义 S3 Endpoint 域名
    publicDomain: (process.env.PUBLIC_DOMAIN || '').toLowerCase(),        // 自定义公开访问域名
    backends,
  };
}

// 确定性哈希：将文件路径固定映射到某个后端 HF 桶索引
async function pickBackendIndex(objectKey, total) {
  if (total <= 1) return 0;
  const data = new TextEncoder().encode(objectKey);
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  const view = new DataView(hashBuffer);
  return view.getUint32(0) % total;
}

// 解析请求是来自公开域名还是 S3 Endpoint，并提取虚拟桶名与对象 Key
function parseIncomingTarget(url, cfg) {
  const host = url.hostname.toLowerCase();
  const isPublicDomain = cfg.publicDomain && (host === cfg.publicDomain || host.endsWith(`.${cfg.publicDomain}`));
  const isEndpointDomain = cfg.endpointDomain && (host === cfg.endpointDomain || host.endsWith(`.${cfg.endpointDomain}`));

  // 判断是否为虚拟主机模式（例如 my-bucket.s3.example.com 或 my-bucket.cdn.example.com）
  let bucket = '';
  let objectPath = url.pathname;

  const baseDomain = isPublicDomain ? cfg.publicDomain : (isEndpointDomain ? cfg.endpointDomain : '');
  if (baseDomain && host !== baseDomain && host.endsWith(`.${baseDomain}`)) {
    bucket = host.slice(0, -(baseDomain.length + 1));
  } else {
    // Path-Style 模式（例如 s3.example.com/my-bucket/file.txt 或 cdn.example.com/my-bucket/file.txt）
    const parts = url.pathname.split('/').filter(Boolean);
    bucket = parts[0] || '';
    objectPath = '/' + parts.slice(1).join('/');
  }

  return { isPublicDomain, isEndpointDomain, bucket, objectPath };
}

// 验证客户端发往代理的 AWS SigV4 签名（接受任意 Region）
async function verifyClientSigV4(request, url, proxyAk, proxySk) {
  const authHeader = request.headers.get('Authorization') || '';
  // 解析 Credential=AK/Date/Region/Service/aws4_request
  const match = authHeader.match(
    /AWS4-HMAC-SHA256\s+Credential=([^/]+)\/(\d{8})\/([^/]+)\/([^/]+)\/aws4_request,\s*SignedHeaders=([^,]+),\s*Signature=([a-f0-9]{64})/
  );
  if (!match) return false;

  const [, clientAk, dateStamp, clientRegion, service, signedHeadersStr, clientSignature] = match;
  if (clientAk !== proxyAk || service !== 's3') return false;

  const amzDate = request.headers.get('x-amz-date');
  if (!amzDate) return false;

  // 构造 Canonical Request 复算签名
  const signedHeaders = signedHeadersStr.split(';');
  const canonicalHeaders = signedHeaders
    .map((h) => `${h.toLowerCase()}:${(request.headers.get(h) || '').trim().replace(/\s+/g, ' ')}\n`)
    .join('');

  // 查询参数按字典序规范化编码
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
    return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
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

  // 派生密钥（直接使用客户端传来的 clientRegion，实现全 Region 兼容）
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

// 向单个 HF 后端桶发起重签名后的请求
async function forwardToHfBackend(request, url, backend, objectPath) {
  const aws = new AwsClient({
    accessKeyId: backend.ak,
    secretAccessKey: backend.sk,
    service: 's3',
    region: 'us-east-1',
  });

  // 拼装 HF Path-Style 地址: https://<namespace>.s3.hf.co/<real_bucket><objectPath>
  const cleanObjectPath = objectPath === '/' ? '' : objectPath;
  const targetUrl = `https://${backend.namespace}.s3.hf.co/${backend.bucket}${cleanObjectPath}${url.search}`;

  // 过滤掉客户端的 Host 和鉴权头，保留 Content-Type / Range 等业务头
  const forwardHeaders = new Headers();
  for (const [k, v] of request.headers.entries()) {
    const lk = k.toLowerCase();
    if (
      lk !== 'host' &&
      lk !== 'authorization' &&
      !lk.startsWith('x-amz-') &&
      !lk.startsWith('x-vercel-') &&
      !lk.startsWith('x-forwarded-')
    ) {
      forwardHeaders.set(k, v);
    }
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

export default async function handler(request) {
  const cfg = getConfig();
  if (!cfg.backends.length) {
    return new Response('No HF_BACKENDS configured', { status: 500 });
  }

  const url = new URL(request.url);
  const method = request.method.toUpperCase();
  const { isPublicDomain, bucket, objectPath } = parseIncomingTarget(url, cfg);

  // 1. 公开域名强制只读拦截
  if (isPublicDomain && method !== 'GET' && method !== 'HEAD') {
    return new Response('Method Not Allowed on Public Domain', { status: 405 });
  }

  // 2. 处理 S3 客户端根目录 ListBuckets 请求 (GET /)
  if (!bucket && method === 'GET') {
    const isAuthed = await verifyClientSigV4(request, url, cfg.proxyAk, cfg.proxySk);
    if (!isAuthed) return new Response('AccessDenied', { status: 403 });

    const xml = `<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Buckets><Bucket><Name>${cfg.virtualBucket}</Name><CreationDate>2026-01-01T00:00:00.000Z</CreationDate></Bucket></Buckets>
</ListAllMyBucketsResult>`;
    return new Response(xml, { status: 200, headers: { 'Content-Type': 'application/xml' } });
  }

  // 3. 校验虚拟桶名是否匹配
  if (bucket !== cfg.virtualBucket) {
    return new Response('NoSuchBucket', { status: 404 });
  }

  // 4. 写操作（PUT / POST / DELETE）必须校验自定义代理 AK/SK
  const isRead = method === 'GET' || method === 'HEAD';
  if (!isRead) {
    const isAuthed = await verifyClientSigV4(request, url, cfg.proxyAk, cfg.proxySk);
    if (!isAuthed) {
      return new Response('SignatureDoesNotMatch / AccessDenied', { status: 403 });
    }
  }

  // 5. 负载均衡路由：根据 objectPath 哈希选中主后端桶
  const primaryIdx = await pickBackendIndex(objectPath, cfg.backends.length);
  const primaryRes = await forwardToHfBackend(request, url, cfg.backends[primaryIdx], objectPath);

  // 6. 如果是单文件读取且主桶返回 404，自动回源尝试其他后端桶（防止扩容加桶后旧文件找不到）
  if (isRead && objectPath !== '/' && primaryRes.status === 404 && cfg.backends.length > 1) {
    for (let i = 0; i < cfg.backends.length; i++) {
      if (i === primaryIdx) continue;
      const fallbackRes = await forwardToHfBackend(request, url, cfg.backends[i], objectPath);
      if (fallbackRes.ok) {
        return withCorsHeaders(fallbackRes);
      }
    }
  }

  return withCorsHeaders(primaryRes);
}

function withCorsHeaders(response) {
  const headers = new Headers(response.headers);
  headers.set('Access-Control-Allow-Origin', '*');
  headers.set('Access-Control-Allow-Methods', 'GET, HEAD, PUT, POST, DELETE, OPTIONS');
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}
