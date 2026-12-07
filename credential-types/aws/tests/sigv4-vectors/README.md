# SigV4 test vectors

The cases of AWS's published SigV4 signing test suite that apply to how the `aws` type signs
(only `host`, `x-amz-date` and, with a session, `x-amz-security-token` are signed; the path is
signed double-encoded, as every service but S3 expects; the body is not signed into a header).
Copied unchanged from the `aws-signing-test-suite/v4` directory of the `aws-sigv4` crate 1.6.6,
which takes them from [awslabs/aws-c-auth v0.9.0](https://github.com/awslabs/aws-c-auth/tree/v0.9.0/tests/aws-signing-test-suite)
(Apache-2.0, Copyright Amazon.com, Inc. or its affiliates).

Left out: cases that sign other headers (`get-header-*`, `post-header-*`,
`post-x-www-form-urlencoded*`), cases with dot segments, repeated slashes, spaces or raw
UTF-8 in the path (the type refuses such paths rather than normalizing them), and
`post-sts-header-after` (a session token sent but not signed).

`tests/sigv4_vectors.rs` runs them.
