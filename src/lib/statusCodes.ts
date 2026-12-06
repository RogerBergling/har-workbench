export interface StatusAdvice {
  title: string
  advice: string
}

const STATUS: Record<number, StatusAdvice> = {
  100: { title: 'Continue', advice: 'The server is signaling that the request may proceed. Rarely seen in HAR files.' },
  101: { title: 'Switching Protocols', advice: 'The connection is being upgraded, usually to WebSocket. Inspect the WS messages.' },
  200: { title: 'OK', advice: 'The request succeeded. If the UI is still wrong, check the response body, cache and downstream logic.' },
  201: { title: 'Created', advice: 'A resource was created. Confirm the Location header and idempotency behavior.' },
  202: { title: 'Accepted', advice: 'The server accepted work asynchronously. Find the job status/polling request.' },
  204: { title: 'No Content', advice: 'Success with no body. Do not expect JSON; check preflight and tracking calls.' },
  206: { title: 'Partial Content', advice: 'A range request succeeded. Check that range headers and media playback match.' },
  301: { title: 'Moved Permanently', advice: 'Permanent redirect. Update hard-coded links; browsers may cache this aggressively.' },
  302: { title: 'Found', advice: 'Temporary redirect. Auth flows often depend on it; verify cookie and Location behavior.' },
  303: { title: 'See Other', advice: 'Redirect after a POST. The follow-up should use GET.' },
  304: { title: 'Not Modified', advice: 'The cached copy was revalidated. Look for ETag/Last-Modified and no response body.' },
  307: { title: 'Temporary Redirect', advice: 'Like 302 but preserves the request method. Check POST redirects carefully.' },
  308: { title: 'Permanent Redirect', advice: 'Like 301 but preserves the request method. Update clients and cached links.' },
  400: { title: 'Bad Request', advice: 'The server rejected the request shape. Check query, headers, JSON schema and encoding.' },
  401: { title: 'Unauthorized', advice: 'Authentication failed or is missing. Check token/cookie expiry, WWW-Authenticate, CORS credentials and clock skew.' },
  403: { title: 'Forbidden', advice: 'Authentication may work but policy denied access. Check scopes, roles, CSRF, WAF rules and IP restrictions.' },
  404: { title: 'Not Found', advice: 'The path or resource is missing. Check deployment, base path, case sensitivity and CDN routing.' },
  405: { title: 'Method Not Allowed', advice: 'The route exists but not for this method. Check the Allow header and API contract.' },
  406: { title: 'Not Acceptable', advice: 'The server cannot satisfy Accept headers. Inspect content negotiation.' },
  407: { title: 'Proxy Authentication Required', advice: 'A proxy requires authentication. Check corporate proxy/VPN credentials.' },
  408: { title: 'Request Timeout', advice: 'The server gave up waiting. Look at request size, network stalls and server timeout settings.' },
  409: { title: 'Conflict', advice: 'State conflict, often a duplicate create or version mismatch. Inspect the response body and retry strategy.' },
  410: { title: 'Gone', advice: 'The resource existed but was intentionally removed. Update links or APIs.' },
  413: { title: 'Payload Too Large', advice: 'The body exceeded a limit. Check reverse-proxy/client_max_body_size and upload limits.' },
  415: { title: 'Unsupported Media Type', advice: 'The Content-Type does not match the endpoint. Check multipart/JSON headers.' },
  418: { title: "I'm a teapot", advice: 'Usually an intentional joke or bot-block response. Check the server rule that produced it.' },
  422: { title: 'Unprocessable Content', advice: 'Syntax was valid but semantic validation failed. Inspect field-level errors.' },
  425: { title: 'Too Early', advice: 'TLS early-data replay protection. Retry after the handshake completes.' },
  429: { title: 'Too Many Requests', advice: 'Rate limited. Inspect Retry-After and add backoff; find duplicate/parallel calls.' },
  431: { title: 'Request Header Fields Too Large', advice: 'Headers—often cookies—exceeded limits. Reduce cookie size and stale cookies.' },
  451: { title: 'Unavailable For Legal Reasons', advice: 'Blocked for policy/legal reasons. Check geo and compliance rules.' },
  500: { title: 'Internal Server Error', advice: 'Server exception. Grab the response body and request ID, then correlate server logs at the exact timestamp.' },
  501: { title: 'Not Implemented', advice: 'The server does not support the method/feature. Check protocol or gateway configuration.' },
  502: { title: 'Bad Gateway', advice: 'An upstream returned an invalid response. Check load balancer, proxy and upstream health/timeouts.' },
  503: { title: 'Service Unavailable', advice: 'The service is overloaded or draining. Check scaling, readiness, retries and upstream dependency health.' },
  504: { title: 'Gateway Timeout', advice: 'A gateway timed out waiting for upstream. Check timeout budgets and downstream latency.' },
  505: { title: 'HTTP Version Not Supported', advice: 'Protocol mismatch at the server/proxy. Check HTTP/2/HTTP/3 downgrade configuration.' },
}

export function statusAdvice(status: number): StatusAdvice {
  if (status === 0) {
    return {
      title: 'No HTTP response',
      advice:
        'The browser did not receive a response. Check DNS, TLS, proxy/VPN, CORS preflight, connection resets and server availability. The server may have no request log at all.',
    }
  }
  return (
    STATUS[status] ?? {
      title: `HTTP ${status}`,
      advice:
        'This status code is not in the built-in reference. Check the response body, RFC semantics and the server/proxy logs for the exact request ID.',
    }
  )
}
