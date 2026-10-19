package semantic

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
)

// 每种协议都显式列出可编辑槽位，并与完整预期对象比较。
// 这不仅检查抽取结果，还确保闭包回填不会误写邻居、角色、工具名或 RPC 标识。
func TestEditableUnitsProtocolMapping(t *testing.T) {
	tests := []struct {
		name, kind      string
		direction       Direction
		input, expected string
		ids, values     []string
	}{
		{"user-agent", UserAgentJSON, Request,
			`{"user_id":"u","messages":[{"role":"user","content":"first"},{"role":"assistant","content":"second"}]}`,
			`{"user_id":"u","messages":[{"role":"user","content":"clean-0"},{"role":"assistant","content":"clean-1"}]}`,
			[]string{"/messages/0/content", "/messages/1/content"}, []string{"first", "second"}},
		{"agent-agent", AgentAgentJSON, Request,
			`{"agent_id":"agent-a","task_id":"task-a","message_id":"m-a","kind":"message","content":"first"}`,
			`{"agent_id":"agent-a","task_id":"task-a","message_id":"m-a","kind":"message","content":"clean-0"}`,
			[]string{"/content"}, []string{"first"}},
		{"mcp-request", MCPToolsJSON, Request,
			`{"jsonrpc":"2.0","id":"rpc-1","method":"tools/call","params":{"name":"trusted-tool","arguments":{"z":"last","a/b~c":["first",{"leaf":"second","count":2}],"flag":true}}}`,
			`{"jsonrpc":"2.0","id":"rpc-1","method":"tools/call","params":{"name":"trusted-tool","arguments":{"z":"clean-2","a/b~c":["clean-0",{"leaf":"clean-1","count":2}],"flag":true}}}`,
			[]string{"/params/arguments/a~1b~0c/0", "/params/arguments/a~1b~0c/1/leaf", "/params/arguments/z"}, []string{"first", "second", "last"}},
		{"mcp-response", MCPToolsJSON, Response,
			`{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"first"},{"type":"image","data":"protected","mimeType":"image/png"}],"structuredContent":{"z":"last","a":{"value":"second"}},"isError":false}}`,
			`{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"clean-0"},{"type":"image","data":"protected","mimeType":"image/png"}],"structuredContent":{"z":"clean-2","a":{"value":"clean-1"}},"isError":false}}`,
			[]string{"/result/content/0/text", "/result/structuredContent/a/value", "/result/structuredContent/z"}, []string{"first", "second", "last"}},
		{"a2a-request", A2ATextJSON, Request,
			`{"jsonrpc":"2.0","id":"rpc-a","method":"message/send","params":{"message":{"role":"user","messageId":"msg-a","parts":[{"kind":"text","text":"first"},{"kind":"text","text":"second"}]}}}`,
			`{"jsonrpc":"2.0","id":"rpc-a","method":"message/send","params":{"message":{"role":"user","messageId":"msg-a","parts":[{"kind":"text","text":"clean-0"},{"kind":"text","text":"clean-1"}]}}}`,
			[]string{"/params/message/parts/0/text", "/params/message/parts/1/text"}, []string{"first", "second"}},
		{"a2a-response", A2ATextJSON, Response,
			`{"jsonrpc":"2.0","id":"rpc-a","result":{"kind":"message","role":"agent","messageId":"msg-b","parts":[{"kind":"text","text":"first"}]}}`,
			`{"jsonrpc":"2.0","id":"rpc-a","result":{"kind":"message","role":"agent","messageId":"msg-b","parts":[{"kind":"text","text":"clean-0"}]}}`,
			[]string{"/result/parts/0/text"}, []string{"first"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var root, expected map[string]any
			if err := json.Unmarshal([]byte(tt.input), &root); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(tt.expected), &expected); err != nil {
				t.Fatal(err)
			}
			units, err := editableUnits(root, tt.kind, tt.direction)
			if err != nil {
				t.Fatal(err)
			}
			if len(units) != len(tt.ids) {
				t.Fatalf("unit count: got %d want %d", len(units), len(tt.ids))
			}
			for i, unit := range units {
				if unit.id != tt.ids[i] || unit.value != tt.values[i] {
					t.Fatalf("unexpected slot %d: %s", i, unit.id)
				}
				unit.write(fmt.Sprintf("clean-%d", i))
			}
			if !reflect.DeepEqual(root, expected) {
				t.Fatal("write changed protected fields or wrong text slot")
			}
		})
	}
}

// 同一个 map 重复遍历仍按键排序；JSON Pointer 必须先转义 ~ 再转义 /，
// 否则带特殊字符的参数名会与嵌套路径混淆。
func TestEditableUnitsStablePointers(t *testing.T) {
	root := map[string]any{"params": map[string]any{"arguments": map[string]any{
		"~1": "one", "/": "two", "": "three", "nested": map[string]any{"z": "four", "a": "five"},
	}}}
	want := []string{"/params/arguments/", "/params/arguments/~1", "/params/arguments/nested/a", "/params/arguments/nested/z", "/params/arguments/~01"}
	for iteration := 0; iteration < 50; iteration++ {
		units, err := editableUnits(root, MCPToolsJSON, Request)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, unit := range units {
			ids = append(ids, unit.id)
		}
		if !reflect.DeepEqual(ids, want) {
			t.Fatalf("unstable or ambiguous pointers: %v", ids)
		}
	}
}

func TestEditableUnitsErrorText(t *testing.T) {
	for _, kind := range []string{MCPToolsJSON, A2ATextJSON} {
		root := map[string]any{"id": "protected", "error": map[string]any{"code": -1, "message": "first", "data": "protected"}}
		units, err := editableUnits(root, kind, Response)
		if err != nil || len(units) != 1 || units[0].id != "/error/message" {
			t.Fatal("missing error text slot")
		}
		units[0].write("clean")
		if root["id"] != "protected" || root["error"].(map[string]any)["data"] != "protected" {
			t.Fatal("error metadata modified")
		}
	}
}

// 超额叶子不截断后继续执行，必须整份拒绝；边界数量则应完整保留。
func TestEditableUnitsBudgetAndUnsupportedProtocol(t *testing.T) {
	for _, size := range []int{MaxMessages, MaxMessages + 1} {
		messages := make([]any, size)
		for i := range messages {
			messages[i] = map[string]any{"role": "user", "content": "text"}
		}
		units, err := editableUnits(map[string]any{"messages": messages}, UserAgentJSON, Request)
		if size == MaxMessages && (err != nil || len(units) != size) {
			t.Fatal("exact budget rejected")
		}
		if size > MaxMessages && (err == nil || units != nil) {
			t.Fatal("excess units not rejected")
		}
	}
	if _, err := editableUnits(map[string]any{}, "unknown", Request); err == nil {
		t.Fatal("unknown protocol accepted")
	}
}
