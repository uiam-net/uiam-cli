module code.zhenbei.tech/uiam/uiam

go 1.22

require (
	github.com/spf13/cobra v1.10.2
	github.com/uiam-net/uiam-sdk-go v0.7.0
)

require (
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/spf13/pflag v1.0.9 // indirect
)

// 依赖锁定（2026-12-11 P0 收口）：v0.7.0 为首个含双入口（NewUserClient/
// NewAdminClient）的 SDK 发布版，go.sum 已钉校验和。本地联调可经 go.work
// （gitignored）接入兄弟仓源码；正式构建/发布一律 GOWORK=off 走锁定版。
