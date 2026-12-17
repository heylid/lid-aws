# SigV4 test vectors

The cases of AWS's published SigV4 signing test suite that apply to how the `aws` type signs:
the path is double-encoded outside S3 (and must be normalized already), and as sent for S3 (the
suite's `*-unnormalized` cases and `get-utf8`, which `sigv4::PathMode::Verbatim` signs); headers
are signed as given (`get-header-value-trim`, `post-header-*`, `post-x-www-form-urlencoded*`
with the `x-amz-content-sha256` the vector sends); the `query-*` files of two cases check the
query-signed form the EKS token uses.
Copied unchanged from the `aws-signing-test-suite/v4` directory of the `aws-sigv4` crate 1.6.6,
which takes them from [awslabs/aws-c-auth v0.9.0](https://github.com/awslabs/aws-c-auth/tree/v0.9.0/tests/aws-signing-test-suite)
(Apache-2.0, Copyright Amazon.com, Inc. or its affiliates).

Left out: cases with a header that repeats or continues on the next line
(`get-header-key-duplicate`, `get-header-value-order`, `get-header-value-multiline`: a client's
header map has one value per name), the `*-normalized` path cases (the type refuses a path it
would have to normalize; `unnormalized_paths_are_refused_outside_s3` covers that) and
`post-sts-header-after` (a session token sent but not signed).

`tests/sigv4_vectors.rs` runs them.
