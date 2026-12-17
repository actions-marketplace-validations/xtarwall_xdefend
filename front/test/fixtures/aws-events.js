// Lambda event fixtures, shaped after AWS's documented examples (API Gateway REST payload 1.0, HTTP API payload 2.0,
// Application Load Balancer, CloudFront viewer-request), trimmed to the fields the adapters read.
export const restV1 = (o = {}) => ({
  resource: "/{proxy+}", path: "/my/path", httpMethod: "GET",
  headers: { Host: "abc123.execute-api.us-east-1.amazonaws.com", "User-Agent": "curl/8.5.0", "X-Forwarded-Proto": "https" },
  multiValueHeaders: { Host: ["abc123.execute-api.us-east-1.amazonaws.com"], "User-Agent": ["curl/8.5.0"], "X-Forwarded-Proto": ["https"] },
  queryStringParameters: null, multiValueQueryStringParameters: null, pathParameters: { proxy: "my/path" },
  requestContext: { accountId: "123456789012", apiId: "abc123", stage: "prod", requestId: "c6af9ac6", identity: { sourceIp: "203.0.113.10", userAgent: "curl/8.5.0" } },
  body: null, isBase64Encoded: false, ...o,
});
export const httpV2 = (o = {}) => ({
  version: "2.0", routeKey: "$default", rawPath: "/my/path", rawQueryString: "",
  cookies: ["session=abc"], headers: { host: "abc123.execute-api.us-east-1.amazonaws.com", "user-agent": "curl/8.5.0", "x-forwarded-proto": "https" },
  requestContext: { accountId: "123456789012", apiId: "abc123", domainName: "abc123.execute-api.us-east-1.amazonaws.com", http: { method: "GET", path: "/my/path", protocol: "HTTP/1.1", sourceIp: "203.0.113.20", userAgent: "curl/8.5.0" }, requestId: "id", stage: "$default" },
  body: undefined, isBase64Encoded: false, ...o,
});
export const alb = (o = {}) => ({
  requestContext: { elb: { targetGroupArn: "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/lambda-tg/abc" } },
  httpMethod: "GET", path: "/lambda", queryStringParameters: {},
  headers: { host: "lambda-alb-123.us-east-1.elb.amazonaws.com", "user-agent": "curl/8.5.0", "x-forwarded-for": "203.0.113.30", "x-forwarded-port": "80", "x-forwarded-proto": "http" },
  body: "", isBase64Encoded: false, ...o,
});
export const cloudfront = (req = {}) => ({
  Records: [{ cf: { config: { distributionDomainName: "d111111abcdef8.cloudfront.net", distributionId: "EDFDVBD6EXAMPLE", eventType: "viewer-request", requestId: "id" },
    request: { clientIp: "203.0.113.40", method: "GET", uri: "/picture.jpg", querystring: "size=large",
      headers: { host: [{ key: "Host", value: "d111111abcdef8.cloudfront.net" }], "user-agent": [{ key: "User-Agent", value: "curl/8.5.0" }] }, ...req } } }],
});
