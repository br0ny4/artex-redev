package db

import (
	"context"
	"database/sql"
	"time"
)

// TaskHandshake 是一次"规范已加载"的声明记录（规范 9.1）。
//
// 模型首响应里说了握手串 → source=agent；模型没说但操作员确认过 → source=operator。
// 平台不假装自己能替模型说这句话，只要求交付物之前有一条可追溯的声明。
type TaskHandshake struct {
	TaskID       int64     `json:"task_id"`
	EngagementID string    `json:"engagement_id"`
	Token        string    `json:"token"`
	Source       string    `json:"source"`
	ObservedAt   time.Time `json:"observed_at"`
}

// RecordTaskHandshake 幂等写入：先到的那条为准（agent 说的不会被操作员确认覆盖）。
func (d *DB) RecordTaskHandshake(ctx context.Context, h TaskHandshake) (TaskHandshake, error) {
	src := h.Source
	if src == "" {
		src = "agent"
	}
	var out TaskHandshake
	err := d.QueryRowContext(ctx, `
INSERT INTO task_handshakes (task_id, engagement_id, token, source)
VALUES ($1, $2, $3, $4)
ON CONFLICT (task_id) DO UPDATE SET task_id = EXCLUDED.task_id
RETURNING task_id, engagement_id, token, source, observed_at`,
		h.TaskID, h.EngagementID, h.Token, src,
	).Scan(&out.TaskID, &out.EngagementID, &out.Token, &out.Source, &out.ObservedAt)
	if err != nil {
		return TaskHandshake{}, err
	}
	return out, nil
}

// GetTaskHandshake 返回该任务的握手记录；没有记录返回 (nil, nil)，调用方据此判断"未声明"。
func (d *DB) GetTaskHandshake(ctx context.Context, taskID int64) (*TaskHandshake, error) {
	var h TaskHandshake
	err := d.QueryRowContext(ctx, `
SELECT task_id, engagement_id, token, source, observed_at FROM task_handshakes WHERE task_id = $1`,
		taskID).Scan(&h.TaskID, &h.EngagementID, &h.Token, &h.Source, &h.ObservedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &h, nil
}

// DeleteTaskHandshake 仅供用例清理（平台不提供"撤回声明"入口：声明过就是声明过）。
func (d *DB) DeleteTaskHandshake(ctx context.Context, taskID int64) error {
	_, err := d.ExecContext(ctx, `DELETE FROM task_handshakes WHERE task_id = $1`, taskID)
	return err
}
