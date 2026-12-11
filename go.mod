module code.zhenbei.tech/uiam/uiam

go 1.22

require (
	github.com/spf13/cobra v1.10.2
	github.com/uiam-net/uiam-sdk-go v0.6.0
)

require (
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/spf13/pflag v1.0.9 // indirect
)

// 发布前置条件：SDK 发布含双入口（NewUserClient/NewAdminClient）的版本后，
// 将本 require 锁定到该版本并回归。本地联调经 go.work（gitignored）接入
// 兄弟仓源码——go build 始终用工作区解析，replace 已移除（P0：干净源码构建）。
