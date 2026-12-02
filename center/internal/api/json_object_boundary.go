package api

import (
	"bytes"
	"encoding/json"
	"io"
)

type jsonContainerFrame struct {
	kind      json.Delim
	expectKey bool
	keys      map[string]struct{}
}

// hasUniqueJSONObjectKeys 在强类型解码前逐 token 检查整个 JSON 对象树。标准库会
// 对重复键采用 last-key-wins；这里使用显式栈，避免恶意深层对象把检查本身变成新的
// 递归栈资源边界。调用方仍须先限制 raw 总字节并验证原始 UTF-8。
func hasUniqueJSONObjectKeys(raw []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	stack := make([]jsonContainerFrame, 0, 4)
	rootStarted := false
	rootComplete := false

	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return rootComplete && len(stack) == 0
		}
		if err != nil || rootComplete {
			return false
		}

		if delimiter, ok := token.(json.Delim); ok {
			switch delimiter {
			case '{', '[':
				if !rootStarted {
					if delimiter != '{' {
						return false
					}
					rootStarted = true
				} else if !consumeJSONValue(&stack) {
					return false
				}
				frame := jsonContainerFrame{kind: delimiter}
				if delimiter == '{' {
					frame.expectKey = true
					frame.keys = make(map[string]struct{})
				}
				stack = append(stack, frame)
			case '}', ']':
				if len(stack) == 0 {
					return false
				}
				top := stack[len(stack)-1]
				expected := json.Delim('}')
				if top.kind == '[' {
					expected = ']'
				}
				if delimiter != expected || (top.kind == '{' && !top.expectKey) {
					return false
				}
				stack = stack[:len(stack)-1]
				if len(stack) == 0 {
					rootComplete = true
				}
			default:
				return false
			}
			continue
		}

		if len(stack) == 0 {
			return false
		}
		top := &stack[len(stack)-1]
		if top.kind == '{' && top.expectKey {
			key, ok := token.(string)
			if !ok {
				return false
			}
			if _, duplicate := top.keys[key]; duplicate {
				return false
			}
			top.keys[key] = struct{}{}
			top.expectKey = false
			continue
		}
		if !consumeJSONValue(&stack) {
			return false
		}
	}
}

func consumeJSONValue(stack *[]jsonContainerFrame) bool {
	if len(*stack) == 0 {
		return false
	}
	top := &(*stack)[len(*stack)-1]
	if top.kind == '{' {
		if top.expectKey {
			return false
		}
		top.expectKey = true
	}
	return true
}
