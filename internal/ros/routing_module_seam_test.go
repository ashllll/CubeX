package ros

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

type routingCall struct {
	path string
	body map[string]any
}

type fakeRoutingREST struct {
	responses  map[string]any
	puts       []routingCall
	patches    []routingCall
	posts      []routingCall
	deletes    []string
	operations []string
	failPut    map[string]error
	onDelete   func(path string)
}

func (f *fakeRoutingREST) Get(path string, _ int64) ([]byte, error) {
	if v, ok := f.responses[path]; ok {
		if err, ok := v.(error); ok {
			return nil, err
		}
		return json.Marshal(v)
	}
	return []byte("[]"), nil
}

func (f *fakeRoutingREST) Put(path string, body any) ([]byte, error) {
	f.puts = append(f.puts, routingCall{path: path, body: routingBodyMap(body)})
	f.operations = append(f.operations, "PUT "+path)
	if err := f.failPut[path]; err != nil {
		return nil, err
	}
	return []byte("{}"), nil
}

func (f *fakeRoutingREST) Patch(path string, body any) error {
	f.patches = append(f.patches, routingCall{path: path, body: routingBodyMap(body)})
	f.operations = append(f.operations, "PATCH "+path)
	return nil
}

func (f *fakeRoutingREST) Delete(path string) error {
	f.deletes = append(f.deletes, path)
	f.operations = append(f.operations, "DELETE "+path)
	if f.onDelete != nil {
		f.onDelete(path)
	}
	return nil
}

func (f *fakeRoutingREST) Post(path string, body any) ([]byte, error) {
	f.posts = append(f.posts, routingCall{path: path, body: routingBodyMap(body)})
	f.operations = append(f.operations, "POST "+path)
	return []byte("{}"), nil
}

func routingBodyMap(body any) map[string]any {
	raw, _ := json.Marshal(body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return out
}

type fakeRoutingDevice struct {
	outboundIP string
	config     map[string]string
	configured bool
	outbound   int
}

func (f *fakeRoutingDevice) checkROSConnection() (bool, string) { return true, "7.25.2" }
func (f *fakeRoutingDevice) configSnapshot() ROSConfig {
	return ROSConfig{Host: f.config["host"], Port: f.config["port"]}
}
func (f *fakeRoutingDevice) GetConfig() map[string]string { return f.config }
func (f *fakeRoutingDevice) GetOutboundIP() string {
	f.outbound++
	return f.outboundIP
}
func (f *fakeRoutingDevice) IsConfigured() bool { return f.configured }

func newSeamRoutingModule(responses map[string]any) (*routingModule, *fakeRoutingREST, *fakeRoutingDevice) {
	rest := &fakeRoutingREST{responses: responses, failPut: map[string]error{}}
	device := &fakeRoutingDevice{
		outboundIP: "192.168.88.228",
		config:     map[string]string{"host": "192.168.88.1", "port": "80"},
		configured: true,
	}
	return newRoutingModule(rest, device), rest, device
}

func baseRoutingResponses() map[string]any {
	return map[string]any{
		"/system/resource": map[string]any{"version": "7.25.2"},
		"/routing/table":   []map[string]any{{".id": "*TBL_CUBEX", "name": "cubex"}},
		"/ip/route": []map[string]any{
			{".id": "*RT_DEFAULT", "dst-address": "0.0.0.0/0", "routing-table": "cubex", "gateway": "192.168.88.1"},
			{".id": "*RT_FIP", "dst-address": "198.18.0.0/15", "routing-table": "main", "gateway": "192.168.88.228", "check-gateway": "ping", "comment": "CubeX-FakeIP-Backtrack"},
			{".id": "*RT_BH", "dst-address": "198.18.0.0/15", "blackhole": "true", "distance": "200", "comment": "CubeX-FakeIP-Blackhole"},
		},
	}
}

func TestRoutingModuleNormalizesTargetAndReconcilesExistingRoute(t *testing.T) {
	mod, rest, device := newSeamRoutingModule(baseRoutingResponses())
	res, err := mod.ApplyRouting("not-an-ip")
	if err != nil {
		t.Fatalf("ApplyRouting failed: %v", err)
	}
	if !res.Success {
		t.Fatalf("expected routing success, got errors=%v", res.Errors)
	}
	if device.outbound == 0 {
		t.Fatalf("expected invalid target to resolve via device outbound IP")
	}
	var patched *routingCall
	for i := range rest.patches {
		if rest.patches[i].path == "/ip/route/*RT_DEFAULT" {
			patched = &rest.patches[i]
			break
		}
	}
	if patched == nil {
		t.Fatalf("expected existing default route to be patched, patches=%v", rest.patches)
	}
	if got := fmt.Sprintf("%v", patched.body["gateway"]); got != "192.168.88.228" {
		t.Fatalf("expected normalized target gateway 192.168.88.228, got %s (body=%v)", got, patched.body)
	}
	foundAction := false
	for _, a := range res.Actions {
		if strings.Contains(a, "192.168.88.228") {
			foundAction = true
		}
	}
	if !foundAction {
		t.Fatalf("expected action to mention normalized target, actions=%v", res.Actions)
	}
}

func TestRoutingModuleMigratesLegacyTablesAfterMangleAndRoutes(t *testing.T) {
	responses := baseRoutingResponses()
	responses["/routing/table"] = []map[string]any{
		{".id": "*TBL_CUBEX", "name": "cubex"},
		{".id": "*TBL_OLD", "name": "table-cubex-8228"},
	}
	responses["/ip/firewall/mangle"] = []map[string]any{
		{".id": "*MG_LEGACY", "chain": "prerouting", "action": "mark-routing", "new-routing-mark": "table-cubex-8228", "src-address-list": "!CUBEX_BYPASS"},
		{".id": "*MG_DANGLING", "chain": "prerouting", "action": "mark-routing", "new-routing-mark": "*400"},
	}
	responses["/ip/route"] = append(responses["/ip/route"].([]map[string]any), map[string]any{
		".id": "*RT_OLD", "dst-address": "0.0.0.0/0", "routing-table": "table-cubex-8228", "gateway": "192.168.99.10",
	})
	mod, rest, _ := newSeamRoutingModule(responses)
	res, err := mod.ApplyRouting("192.168.99.10")
	if err != nil {
		t.Fatalf("ApplyRouting failed: %v", err)
	}
	if !res.Success {
		t.Fatalf("expected routing success, got errors=%v", res.Errors)
	}
	idx := func(op string) int {
		for i, got := range rest.operations {
			if got == op {
				return i
			}
		}
		return -1
	}
	iMangle := idx("DELETE /ip/firewall/mangle/*MG_LEGACY")
	iDangling := idx("DELETE /ip/firewall/mangle/*MG_DANGLING")
	iRoute := idx("DELETE /ip/route/*RT_OLD")
	iTable := idx("DELETE /routing/table/*TBL_OLD")
	if iMangle == -1 || iDangling == -1 || iRoute == -1 || iTable == -1 {
		t.Fatalf("expected legacy mangle, dangling mangle, legacy route and table deletions, operations=%v", rest.operations)
	}
	if !(iMangle < iRoute && iRoute < iTable && iDangling < iTable) {
		t.Fatalf("expected mangle -> route -> table safety order, operations=%v", rest.operations)
	}
	foundMigration := false
	for _, a := range res.Actions {
		if strings.Contains(a, "热迁移") {
			foundMigration = true
		}
	}
	if !foundMigration {
		t.Fatalf("expected migration action, actions=%v", res.Actions)
	}
}

func TestRoutingModuleAccumulatesPartialErrorsAndContinues(t *testing.T) {
	responses := baseRoutingResponses()
	responses["/routing/table"] = []map[string]any{}
	mod, rest, _ := newSeamRoutingModule(responses)
	rest.failPut["/routing/table"] = fmt.Errorf("boom")
	res, err := mod.ApplyRouting("192.168.99.10")
	if err != nil {
		t.Fatalf("expected ApplyRouting to return partial result, got error: %v", err)
	}
	if res.Success {
		t.Fatalf("expected partial failure result to be unsuccessful")
	}
	errText := strings.Join(res.Errors, " | ")
	if !strings.Contains(errText, "创建路由表 cubex 失败: boom") {
		t.Fatalf("expected routing table error to be accumulated, errors=%v", res.Errors)
	}
	if len(res.Actions) == 0 {
		t.Fatalf("expected subsequent reconciliation actions to continue after partial failure")
	}
	patchedDefault := false
	for _, call := range rest.patches {
		if call.path == "/ip/route/*RT_DEFAULT" {
			patchedDefault = true
		}
	}
	if !patchedDefault {
		t.Fatalf("expected existing default route reconciliation to continue, patches=%v", rest.patches)
	}
}

func TestRoutingModuleTransportFailureStopsBeforeAnyWrites(t *testing.T) {
	mod, rest, _ := newSeamRoutingModule(map[string]any{
		"/system/resource": fmt.Errorf("connection refused"),
	})
	res, err := mod.ApplyRouting("192.168.99.10")
	if err == nil || !strings.Contains(err.Error(), "无法连接或鉴权 RouterOS REST API") {
		t.Fatalf("expected transport failure error, got res=%v err=%v", res, err)
	}
	if len(rest.puts) != 0 || len(rest.patches) != 0 || len(rest.deletes) != 0 || len(rest.posts) != 0 {
		t.Fatalf("expected zero writes after transport failure, puts=%v patches=%v deletes=%v posts=%v", rest.puts, rest.patches, rest.deletes, rest.posts)
	}
}
