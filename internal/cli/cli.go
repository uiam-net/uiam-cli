// UIAM 官方 CLI（Go，cobra），由 uiam-sdk-go 直接背书：薄壳原则——
// flags → SDK 调用 → stdout 纯 JSON，零业务逻辑。
//
// 一份实现、两个受众面二进制（命令分布即最小惊讶：用户拿到的二进制里
// 没有管理命令可敲）：
//   - uiam     用户自助：登录/刷新/登出、上下文切换、自己的会话与 API Key
//   - uiamctl  管理面：系统引导、租户开通、目录/应用/webhook/工具面 + 机器令牌
//
// 共享底座（本文件 + 同包命令集）：输出契约、审计头、Agent 机器凭证管线。
// 注意拆 CLI 不是安全边界——真正的守卫在服务端（机器 token 进不了
// /v1/user、匿名面只放 init/captcha）；拆的价值是受众降噪与分发面控制。
//
// 输出契约（Agent-native，对齐 Cloudflare cf 范式）：
//   - stdout 仅结构化 JSON（人机双模式，默认机器可消费）
//   - 提示/错误走 stderr；退出码：0=成功，1=语义性失败（探针未授权等），
//     2=传输/API 错误
//   - 无交互：非 TTY 漏必填参数立即非 0 退出
//   - 每个请求带 X-Client: <二进制名>/v0 审计头
//
// 令牌纪律：--token 显式传入为第一优先。Agent 模式（2026-12-12）：
// 环境变量 UIAM_CLIENT_ID/UIAM_CLIENT_SECRET（client_credentials 凭证）
// 存在且未给 --token 时，CLI 自动换发短寿命机器令牌——secret 只从环境
// 读取、绝不落盘；磁盘缓存（0600，tmpdir）只存短寿 access_token（TTL 感知，
// 剩余 <60s 即弃），UIAM_TOKEN_CACHE=0 可整体关闭缓存。
package cli

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	uiam "github.com/uiam-net/uiam-sdk-go"
	"github.com/uiam-net/uiam-sdk-go/authentication"

	"github.com/spf13/cobra"
)

// Kind 决定装配哪一个受众面（一份实现，两个二进制）。
type Kind int

const (
	User  Kind = iota // uiam：终端用户自助
	Admin             // uiamctl：管理员/运维/Agent
)

func (k Kind) name() string {
	if k == User {
		return "uiam"
	}
	return "uiamctl"
}

func (k Kind) short() string {
	if k == User {
		return "UIAM 用户 CLI（登录/会话/上下文/个人 API Key；stdout 纯 JSON）"
	}
	return "UIAM 管理 CLI（系统引导/租户开通/目录与应用管理；stdout 纯 JSON）"
}

func (k Kind) auditHeader() string { return k.name() + "/v0" }

var baseURL string

var active Kind // 进程生命周期内固定（Main 入口设置）

// Main 是两个二进制 cmd/uiam 与 cmd/uiamctl 的共享入口。
func Main(k Kind) {
	active = k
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
		Use:   active.name(),
		Short: active.short(),
	}
	root.PersistentFlags().StringVar(&baseURL, "base-url",
		envOr("UIAM_BASE_URL", "http://127.0.0.1:8081"),
		"UIAM 服务地址（环境变量 UIAM_BASE_URL）")

	// 会话生命周期命令两个受众面都有（管理员和用户都要登录/登出）。
	auth := newAuthCmd()
	root.AddCommand(auth)

	if active == User {
		// 用户自助：自己的会话与 API Key + 上下文切换 + 我是谁。
		root.AddCommand(newSessionCmd(), newApiKeyCmd())
		auth.AddCommand(newSwitchContextCmd(), newMeCmd())
		return root
	}

	// 管理面：系统引导/开通/目录/应用/webhook/工具面 + 机器令牌（Agent 用）。
	auth.AddCommand(newMachineTokenCmd())
	root.AddCommand(
		newSystemCmd(),
		newAppCmd(),
		newProvisionCmd(),
		newRoleCmd(),
		newPermissionsCmd(),
		newUserCmd(),
		newSpaceCmd(),
		newOrgCmd(),
		newAuthzCmd(),
		newWebhookCmd(),
		newToolProviderCmd(),
	)
	return root
}

// newClient 构造带审计头的 SDK 客户端；token 非空时注入会话令牌；
// token 为空且 Agent 机器凭证在场时自动换发短寿命机器令牌（见文件头
// 「令牌纪律」）。extraHeaders 为 k/v 成对的附加头（如 switch-context 的
// X-Space-Id，2026-12-11 实跑校准：服务端要求该头与 body space_id 一致）。
func newClient(token string, extraHeaders ...string) (*uiam.Client, error) {
	headers := map[string]string{"X-Client": active.auditHeader()}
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
	if token == "" {
		if mc := machineCredentials(); mc != nil {
			minted, err := mintAgentToken(c, mc)
			if err != nil {
				return nil, err
			}
			token = minted
		}
	}
	if token != "" {
		c.Tokens().Set(token, "")
	}
	return c, nil
}

// requireToken 需要会话的命令的统一入口校验：--token 或 Agent 机器凭证
// （UIAM_CLIENT_ID/UIAM_CLIENT_SECRET）二选一。
func requireToken(token, what string) error {
	if token != "" || machineCredentials() != nil {
		return nil
	}
	return fmt.Errorf(
		"%s requires --token 或环境凭证 UIAM_CLIENT_ID/UIAM_CLIENT_SECRET（无状态 CLI：令牌由调用方保管传入）",
		what)
}

// ---- Agent 机器凭证（client_credentials）----

type machineCred struct{ id, secret string }

var uuidShape = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func machineCredentials() *machineCred {
	id, secret := os.Getenv("UIAM_CLIENT_ID"), os.Getenv("UIAM_CLIENT_SECRET")
	if id == "" || secret == "" {
		return nil
	}
	return &machineCred{id: id, secret: secret}
}

// mintAgentToken 用 client_credentials 换发短寿命机器令牌；带 0600 磁盘缓存
// （仅短寿 access_token，TTL 感知；UIAM_TOKEN_CACHE=0 关闭）。
func mintAgentToken(c *uiam.Client, mc *machineCred) (string, error) {
	if tok, ok := cachedAgentToken(mc); ok {
		return tok, nil
	}
	resp, err := c.Authentication.OIDC.ClientCredentials(context.Background(), &authentication.ClientCredentialsRequest{
		ClientID: mc.id, ClientSecret: mc.secret,
	})
	if err != nil {
		return "", fmt.Errorf("agent credentials exchange（检查 UIAM_CLIENT_ID/UIAM_CLIENT_SECRET）: %w", err)
	}
	if resp.AccessToken == "" {
		return "", fmt.Errorf("agent credentials exchange: 空 access_token")
	}
	cacheAgentToken(mc, resp)
	return resp.AccessToken, nil
}

func agentTokenCachePath(mc *machineCred) string {
	sum := sha256.Sum256([]byte(mc.id + "\x00" + mc.secret + "\x00" + baseURL))
	return filepath.Join(os.TempDir(), fmt.Sprintf("uiam-agent-%x.json", sum[:8]))
}

type agentTokenCacheEntry struct {
	AccessToken string    `json:"access_token"`
	ExpiresAt   time.Time `json:"expires_at"`
}

func cachedAgentToken(mc *machineCred) (string, bool) {
	if os.Getenv("UIAM_TOKEN_CACHE") == "0" {
		return "", false
	}
	b, err := os.ReadFile(agentTokenCachePath(mc))
	if err != nil {
		return "", false
	}
	var entry agentTokenCacheEntry
	if json.Unmarshal(b, &entry) != nil {
		return "", false
	}
	if entry.AccessToken == "" || time.Until(entry.ExpiresAt) < time.Minute {
		return "", false
	}
	return entry.AccessToken, true
}

func cacheAgentToken(mc *machineCred, resp *authentication.OIDCTokenResponse) {
	if os.Getenv("UIAM_TOKEN_CACHE") == "0" || resp.ExpiresIn <= 0 {
		return
	}
	entry := agentTokenCacheEntry{
		AccessToken: resp.AccessToken,
		ExpiresAt:   time.Now().Add(time.Duration(resp.ExpiresIn-60) * time.Second),
	}
	b, err := json.Marshal(entry)
	if err != nil {
		return
	}
	_ = os.WriteFile(agentTokenCachePath(mc), b, 0o600)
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
