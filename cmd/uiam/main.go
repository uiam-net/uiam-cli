// uiam 是 UIAM 用户 CLI 入口：登录/刷新/登出、上下文切换、自己的会话
// 与 API Key。实现与 uiamctl 共享（internal/cli），仅受众面装配不同。
package main

import "code.zhenbei.tech/uiam/uiam/internal/cli"

func main() { cli.Main(cli.User) }
