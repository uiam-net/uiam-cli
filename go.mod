module code.zhenbei.tech/uiam/uiam

go 1.22

require (
	github.com/uiam-net/uiam-sdk-go v0.0.0
	github.com/spf13/cobra v1.10.2
)

require (
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/spf13/pflag v1.0.9 // indirect
)

// 本地联调：SDK 未发布时直连兄弟仓（发布后移除 replace 即可）。
replace github.com/uiam-net/uiam-sdk-go => ../uiam-sdk-go
