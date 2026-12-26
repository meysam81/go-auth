module github.com/meysam81/go-auth/redisstore

go 1.26.12

require (
	github.com/meysam81/go-auth/v2 v2.0.0-alpha.5.0.20261225173702-e9544eabef84
	github.com/redis/go-redis/v9 v9.24.1
)

require (
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	go.uber.org/atomic v1.12.0 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

// For development in this repository. A consumer's build ignores it.
replace github.com/meysam81/go-auth/v2 => ../
