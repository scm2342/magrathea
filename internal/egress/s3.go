package egress

// A minimal client of S3 and compatible storage (plan 44 §3.6): only PutObject and HeadObject, with AWS Signature
// Version 4 and the hash of the payload. Path addressing (https://endpoint/bucket/key). No AWS SDK (A10).

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // Content-MD5 is a header that S3 requires for object lock, not a security function
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// S3 is an S3 target.
type S3 struct {
	Endpoint  string // https://host[:port]
	Region    string
	Bucket    string
	AccessKey string
	Secret    string
}

// objectURL is the URL of a key (path addressing): each segment of the path encoded.
func (t S3) objectURL(key string) string {
	segs := strings.Split(t.Bucket+"/"+key, "/")
	for i, s := range segs {
		segs[i] = uriEncode(s)
	}
	return strings.TrimSuffix(t.Endpoint, "/") + "/" + strings.Join(segs, "/")
}

// Put uploads body as the object key (PutObject): If-None-Match: * (no overwrite), Content-MD5 and
// x-amz-checksum-sha256 (a bucket with object lock requires a checksum). The error has a reason (Reason).
func (t S3) Put(ctx context.Context, c *http.Client, key string, body []byte, now time.Time) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, t.objectURL(key), bytes.NewReader(body))
	if err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	md := md5.Sum(body) //nolint:gosec // see the import
	req.ContentLength = int64(len(body))
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Content-MD5", base64.StdEncoding.EncodeToString(md[:]))
	req.Header.Set("If-None-Match", "*")
	req.Header.Set("X-Amz-Checksum-Sha256", base64.StdEncoding.EncodeToString(sum[:]))
	req.Header.Set("X-Amz-Content-Sha256", hex.EncodeToString(sum[:]))
	t.sign(req, hex.EncodeToString(sum[:]), now)
	return do(c, req)
}

// Head returns the size of the object key (HeadObject; the check of a second node, plan 44 §3.9).
func (t S3) Head(ctx context.Context, c *http.Client, key string, now time.Time) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, t.objectURL(key), nil)
	if err != nil {
		return 0, err
	}
	empty := sha256.Sum256(nil)
	req.Header.Set("X-Amz-Content-Sha256", hex.EncodeToString(empty[:]))
	t.sign(req, hex.EncodeToString(empty[:]), now)
	return head(c, req)
}

// sign adds the Authorization header of AWS Signature Version 4 (service s3) over the host and all headers of req.
func (t S3) sign(req *http.Request, payloadHash string, now time.Time) {
	SignV4(req, payloadHash, t.AccessKey, t.Secret, t.Region, "s3", now)
}

// SignV4 adds X-Amz-Date and the Authorization header of AWS Signature Version 4: the signed headers are the host
// and all headers of req (lower case, sorted).
func SignV4(req *http.Request, payloadHash, accessKey, secret, region, service string, now time.Time) {
	amzDate := now.UTC().Format("20060102T150405Z")
	day := amzDate[:8]
	req.Header.Set("X-Amz-Date", amzDate)
	headers := map[string]string{"host": req.URL.Host}
	if req.Host != "" {
		headers["host"] = req.Host
	}
	for k, v := range req.Header {
		headers[strings.ToLower(k)] = strings.Join(trimAll(v), ",")
	}
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	sort.Strings(names)
	var canonHeaders strings.Builder
	for _, k := range names {
		canonHeaders.WriteString(k + ":" + headers[k] + "\n")
	}
	signed := strings.Join(names, ";")
	path := req.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	canonical := strings.Join([]string{req.Method, path, canonicalQuery(req.URL.Query()), canonHeaders.String(), signed,
		payloadHash}, "\n")
	scope := day + "/" + region + "/" + service + "/aws4_request"
	h := sha256.Sum256([]byte(canonical))
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(h[:])
	k := hmacSHA256([]byte("AWS4"+secret), day)
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, service)
	k = hmacSHA256(k, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(k, toSign))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+accessKey+"/"+scope+", SignedHeaders="+signed+
		", Signature="+sig)
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

// trimAll trims the values of a header and makes each run of spaces one space (SigV4).
func trimAll(vs []string) []string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = strings.Join(strings.Fields(v), " ")
	}
	return out
}

func canonicalQuery(q url.Values) string {
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vs := append([]string(nil), q[k]...)
		sort.Strings(vs)
		for _, v := range vs {
			parts = append(parts, uriEncode(k)+"="+uriEncode(v))
		}
	}
	return strings.Join(parts, "&")
}

// uriEncode is the URI encoding of SigV4: all bytes except A-Z a-z 0-9 - _ . ~ as %XX (upper case).
func uriEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteString("%" + strings.ToUpper(hex.EncodeToString([]byte{c})))
	}
	return b.String()
}
