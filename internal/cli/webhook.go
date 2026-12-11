package cli

import (
	"github.com/spf13/cobra"

	"github.com/uiam-net/uiam-sdk-go/management"
	rest "github.com/uiam-net/uiam-sdk-go/rest"
)

func newWebhookCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "webhook", Short: "Webhook 订阅（/admv1/webhooks）"}
	cmd.AddCommand(newWebhookCreateCmd(), newWebhookListCmd(), newWebhookToggleCmd(),
		newWebhookDeliveriesCmd(), newWebhookDeleteCmd())
	return cmd
}

func newWebhookCreateCmd() *cobra.Command {
	var token, name, urlStr, secret, contentType string
	var events []string
	cmd := &cobra.Command{
		Use:   "create",
		Short: "建订阅（secret 只在请求中出现，响应只回 has_secret）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireTokenOrMachine(token, "webhook create"); err != nil {
				return err
			}
			c, err := newAdminManaged(cmd.Context(), token)
			if err != nil {
				return err
			}
			resp, err := c.Tenant.Webhooks.Create(cmd.Context(), &management.SaveWebhookRequest{
				Name: name, URL: urlStr, Events: events, Secret: secret, ContentType: contentType,
			})
			if err != nil {
				return fmtError("webhook create", err)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "管理会话令牌（必填）")
	cmd.Flags().StringVar(&name, "name", "", "订阅名（必填）")
	cmd.Flags().StringVar(&urlStr, "url", "", "回调地址（必填）")
	cmd.Flags().StringArrayVar(&events, "event", nil, "事件类型（可多次，必填≥1）")
	cmd.Flags().StringVar(&secret, "secret", "", "签名密钥（HMAC）")
	cmd.Flags().StringVar(&contentType, "content-type", "application/json", "请求体类型")
	_ = cmd.MarkFlagRequired("name")
	_ = cmd.MarkFlagRequired("url")
	_ = cmd.MarkFlagRequired("event")
	return cmd
}

func newWebhookListCmd() *cobra.Command {
	var token string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "订阅分页列表",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireTokenOrMachine(token, "webhook list"); err != nil {
				return err
			}
			c, err := newAdminManaged(cmd.Context(), token)
			if err != nil {
				return err
			}
			resp, err := c.Tenant.Webhooks.List(cmd.Context(), rest.PageQuery{Size: 100})
			if err != nil {
				return fmtError("webhook list", err)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "管理会话令牌（必填）")
	return cmd
}

func newWebhookToggleCmd() *cobra.Command {
	var token, id string
	var enabled bool
	cmd := &cobra.Command{
		Use:   "toggle",
		Short: "启用/禁用订阅",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireTokenOrMachine(token, "webhook toggle"); err != nil {
				return err
			}
			c, err := newAdminManaged(cmd.Context(), token)
			if err != nil {
				return err
			}
			resp, err := c.Tenant.Webhooks.Toggle(cmd.Context(), id, enabled)
			if err != nil {
				return fmtError("webhook toggle", err)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "管理会话令牌（必填）")
	cmd.Flags().StringVar(&id, "webhook", "", "订阅 uuid（必填）")
	cmd.Flags().BoolVar(&enabled, "enabled", true, "true=启用 / false=禁用")
	_ = cmd.MarkFlagRequired("webhook")
	return cmd
}

func newWebhookDeliveriesCmd() *cobra.Command {
	var token, id string
	cmd := &cobra.Command{
		Use:   "deliveries",
		Short: "投递记录（分页）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireTokenOrMachine(token, "webhook deliveries"); err != nil {
				return err
			}
			c, err := newAdminManaged(cmd.Context(), token)
			if err != nil {
				return err
			}
			resp, err := c.Tenant.Webhooks.Deliveries(cmd.Context(), id, rest.PageQuery{Size: 50})
			if err != nil {
				return fmtError("webhook deliveries", err)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "管理会话令牌（必填）")
	cmd.Flags().StringVar(&id, "webhook", "", "订阅 uuid（必填）")
	_ = cmd.MarkFlagRequired("webhook")
	return cmd
}

func newWebhookDeleteCmd() *cobra.Command {
	var token, id string
	cmd := &cobra.Command{
		Use:   "delete",
		Short: "删除订阅（204）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireTokenOrMachine(token, "webhook delete"); err != nil {
				return err
			}
			c, err := newAdminManaged(cmd.Context(), token)
			if err != nil {
				return err
			}
			if err := c.Tenant.Webhooks.Delete(cmd.Context(), id); err != nil {
				return fmtError("webhook delete", err)
			}
			return emit(map[string]any{"webhook": id, "deleted": true})
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "管理会话令牌（必填）")
	cmd.Flags().StringVar(&id, "webhook", "", "订阅 uuid（必填）")
	_ = cmd.MarkFlagRequired("webhook")
	return cmd
}
