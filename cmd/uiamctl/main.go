// uiamctl 是 UIAM 管理 CLI 入口：系统引导（init）、租户开通、目录与应用
// 管理、webhook/工具面与机器令牌。实现与 uiam 共享（internal/cli），
// 仅受众面装配不同——机器令牌与 Agent 凭证管线只在此装配。
package main

import "code.zhenbei.tech/uiam/uiam/internal/cli"

func main() { cli.Main(cli.Admin) }
