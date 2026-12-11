package main

import (
	"github.com/spf13/cobra"
)

func newSessionCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "sessions", Short: "在线会话（/v1/user/sessions）"}
	cmd.AddCommand(newSessionListCmd(), newSessionRevokeCmd())
	return cmd
}

func newSessionListCmd() *cobra.Command {
	var token string
	var page, size int64
	cmd := &cobra.Command{
		Use:   "list",
		Short: "当前身份的会话列表（is_current 标记当前）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireToken(token, "sessions list"); err != nil {
				return err
			}
			c, err := newClient(token)
			if err != nil {
				return err
			}
			resp, err := c.Sessions.List(cmd.Context(), page, size)
			if err != nil {
				return fmtError("sessions list", err)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "会话令牌（必填）")
	cmd.Flags().Int64Var(&page, "page", 1, "页码（1 起）")
	cmd.Flags().Int64Var(&size, "size", 20, "页大小")
	_ = cmd.MarkFlagRequired("token")
	return cmd
}

func newSessionRevokeCmd() *cobra.Command {
	var token, session string
	cmd := &cobra.Command{
		Use:   "revoke",
		Short: "吊销指定会话（被吊销令牌即刻失效）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireToken(token, "sessions revoke"); err != nil {
				return err
			}
			c, err := newClient(token)
			if err != nil {
				return err
			}
			if err := c.Sessions.Revoke(cmd.Context(), session); err != nil {
				return fmtError("sessions revoke", err)
			}
			return emit(map[string]any{"session": session, "revoked": true})
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "会话令牌（必填）")
	cmd.Flags().StringVar(&session, "session", "", "会话 id（必填）")
	_ = cmd.MarkFlagRequired("token")
	_ = cmd.MarkFlagRequired("session")
	return cmd
}
