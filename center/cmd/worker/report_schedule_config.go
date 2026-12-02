package main

import (
	"errors"
	"strings"
	"time"
)

// Worker 定时报告的生产资源边界。调度默认关闭；一旦显式启用，周期与
// 滚动窗口都必须在固定范围内，不允许运维误配把 DB/AI/日志路径变成近忙循环。
const (
	minReportSchedule            = time.Hour
	maxReportSchedule            = 30 * 24 * time.Hour
	defaultReportWindow          = 24 * time.Hour
	minReportWindow              = time.Hour
	maxReportWindow              = 90 * 24 * time.Hour
	maxReportDurationSettingSize = 64
)

var errInvalidReportScheduleConfig = errors.New("worker: invalid scheduled report configuration")

type scheduledReportConfig struct {
	enabled bool
	every   time.Duration
	window  time.Duration
}

// parseScheduledReportConfig 是无 I/O 解析边界，便于把所有极值锁在单元测试。
// schedule 留空保持历史的默认关闭语义，此时 window 不参与判定；显式启用
// 后，window 留空才使用 24h 默认值。所有显式坏值只返回固定哨兵，不包装原文。
func parseScheduledReportConfig(scheduleRaw, windowRaw string) (scheduledReportConfig, error) {
	if len(scheduleRaw) > maxReportDurationSettingSize {
		return scheduledReportConfig{}, errInvalidReportScheduleConfig
	}
	scheduleRaw = strings.TrimSpace(scheduleRaw)
	if scheduleRaw == "" {
		return scheduledReportConfig{}, nil
	}
	every, ok := parseBoundedReportDuration(scheduleRaw, minReportSchedule, maxReportSchedule)
	if !ok {
		return scheduledReportConfig{}, errInvalidReportScheduleConfig
	}

	window := defaultReportWindow
	if len(windowRaw) > maxReportDurationSettingSize {
		return scheduledReportConfig{}, errInvalidReportScheduleConfig
	}
	if value := strings.TrimSpace(windowRaw); value != "" {
		var valid bool
		window, valid = parseBoundedReportDuration(value, minReportWindow, maxReportWindow)
		if !valid {
			return scheduledReportConfig{}, errInvalidReportScheduleConfig
		}
	}

	return scheduledReportConfig{enabled: true, every: every, window: window}, nil
}

func parseBoundedReportDuration(value string, minValue, maxValue time.Duration) (time.Duration, bool) {
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed < minValue || parsed > maxValue {
		return 0, false
	}
	return parsed, true
}
