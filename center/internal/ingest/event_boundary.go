package ingest

import "github.com/sentineledr/center/internal/model"

const (
	// Agent 入口限制 2 MiB 原始动态字节；[]byte 经 JSON base64 后最多约扩大到 4/3。
	// Center 按解码后的字符串计费，3 MiB 因而覆盖该合法转换并保留固定余量。
	maxInboundEventBytes  = model.MaxEventDynamicBytes
	maxInboundEventValues = model.MaxEventValues
	maxInboundEventDepth  = model.MaxEventDataDepth
)

// validInboundEvent 对 JSON 解码后的成功值重新执行独立资源预算。生产入口通常只会
// 产生 JSON 基元、map 与 slice；反射分支同时让直接调用和未来解码器变更保持失败关闭。
func validInboundEvent(event Event) bool {
	return model.ValidEventSuccessValue(event)
}
