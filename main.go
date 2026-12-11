// uiam 是 UIAM 的官方操作 CLI（Go，cobra），由 uiam-sdk-go 直接背书：
// 薄壳原则——flags → SDK 调用 → stdout 纯 JSON，零业务逻辑。
//
// 输出契约（Agent-native，对齐 Cloudflare cf 范式）：
//   - stdout 仅结构化 JSON（人机双模式，默认机器可消费）
//   - 提示/错误走 stderr；退出码：0=成功，1=语义性失败（探针未授权等），
//     2=传输/API 错误
//   - 无交互：非 TTY 漏必填参数立即非 0 退出
//   - 每个请求带 X-Client: uiam-cli/v0 审计头
//
// 令牌纪律：CLI 无状态——不落盘、不进钥匙串；登录/机器令牌由调用方
// （测试编排层/Agent）自行保管并经 --token 显式传入。
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	uiam "code.zhenbei.tech/uiam/sdk-go"

	"github.com/spf13/cobra"
)

const auditHeader = "uiam-cli/v0"

var baseURL string

func main() {
	root := newRoot()
	if err := root.Execute(); err != nil {
		// 错误体也结构化（stdout 保持纯数据，错误走 stderr）。
		_ = json.NewEncoder(os.Stderr).Encode(map[string]any{
			"error": map[string]any{
				"kind":    "cli",
				"message": err.Error(),
			},
		})
		os.Exit(2)
	}
}

func newRoot() *cobra.Command {
	root := &cobra.Command{
		Use:   "uiam",
		Short: "UIAM 官方操作 CLI（SDK 封装，stdout 纯 JSON）",
	}
	root.PersistentFlags().StringVar(&baseURL, "base-url",
		envOr("UIAM_BASE_URL", "http://127.0.0.1:8081"),
		"UIAM 服务地址（环境变量 UIAM_BASE_URL）")
	root.AddCommand(
		newSystemCmd(),
		newAuthCmd(),
		newAppCmd(),
		newProvisionCmd(),
		newRoleCmd(),
		newPermissionsCmd(),
		newUserCmd(),
		newSpaceCmd(),
		newSessionCmd(),
		newOrgCmd(),
		newAuthzCmd(),
		newWebhookCmd(),
		newApiKeyCmd(),
		newToolProviderCmd(),
	)
	return root
}

// newClient 构造带审计头的 SDK 客户端；token 非空时注入会话令牌；
// extraHeaders 为 k/v 成对的附加头（如 switch-context 的 X-Space-Id，
// 2026-12-11 实跑校准：服务端要求该头与 body space_id 一致）。
func newClient(token string, extraHeaders ...string) (*uiam.Client, error) {
	headers := map[string]string{"X-Client": auditHeader}
	for i := 0; i+1 < len(extraHeaders); i += 2 {
		if extraHeaders[i+1] != "" {
			headers[extraHeaders[i]] = extraHeaders[i+1]
		}
	}
	c, err := uiam.New(uiam.Config{
		BaseURL:       strings.TrimRight(baseURL, "/"),
		DefaultHeader: headers,
	})
	if err != nil {
		return nil, err
	}
	if token != "" {
		c.Tokens().Set(token, "")
	}
	return c, nil
}

// requireToken 需要会话的命令的统一入口校验。
func requireToken(token, what string) error {
	if token == "" {
		return fmt.Errorf("%s requires --token（无状态 CLI：令牌由调用方保管传入）", what)
	}
	return nil
}

// emit 结果输出：stdout 纯 JSON（缩进仅为可读性，结构不变）。
func emit(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// semanticFail 语义性失败（退出码 1）：结果仍是结构化 JSON，判定权在调用方。
func semanticFail(v any) error {
	if err := emit(v); err != nil {
		return err
	}
	os.Exit(1)
	return nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

var _ = context.Background // 保留导入占位（子命令使用）

// fmtError 统一命令错误包装（what: err）。
func fmtError(what string, err error) error {
	return fmt.Errorf("%s: %w", what, err)
}
