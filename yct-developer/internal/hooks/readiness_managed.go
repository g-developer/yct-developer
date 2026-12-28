package hooks

import (
	"bytes"
	"encoding/json"
	"reflect"
)

func managedComplete(host string, doc map[string]any, snapshot string) bool {
	spec, ok := getHostReadinessStrategies()[host]
	if !ok || spec.managedComplete == nil {
		return false
	}
	return spec.managedComplete(doc, snapshot)
}

func agyManagedComplete(doc map[string]any, snapshot string) bool {
	expected, errExp := json.Marshal(buildAGYManagedEntry(snapshot))
	if errExp != nil {
		return false
	}
	actual, errAct := json.Marshal(doc[AGYManagedKey])
	if errAct != nil {
		return false
	}
	return string(expected) == string(actual)
}

func claudeManagedComplete(doc map[string]any, snapshot string) bool {
	specs := claudeManagedEvents()
	expected := make(map[string]map[string]any, len(specs))
	order := make([]string, 0, len(specs))
	for _, s := range specs {
		order = append(order, s.Event)
		expected[s.Event] = buildClaudeManagedGroup(s, snapshot)
	}
	return managedHookEventsComplete(doc, order, expected, isManagedClaudeHandler, nil)
}

func codexManagedComplete(doc map[string]any, snapshot string) bool {
	specs := codexManagedEvents()
	expected := make(map[string]map[string]any, len(specs))
	order := make([]string, 0, len(specs))
	for _, s := range specs {
		order = append(order, s.Event)
		expected[s.Event] = buildCodexManagedGroup(s, snapshot)
	}
	return managedHookEventsComplete(doc, order, expected, isManagedCodexHandler, codexEventHasTrustShiftRisk)
}

func managedHookEventsComplete(
	doc map[string]any,
	order []string,
	expectedByEvent map[string]map[string]any,
	isManaged func(any) bool,
	trustRisk func([]any) bool,
) bool {
	events, ok := doc["hooks"].(map[string]any)
	if !ok {
		return false
	}
	var marshalBuf bytes.Buffer
	for _, event := range order {
		if !singleManagedEventComplete(events, event, expectedByEvent[event], &marshalBuf, isManaged, trustRisk) {
			return false
		}
	}
	return true
}

func singleManagedEventComplete(
	events map[string]any,
	event string,
	expected map[string]any,
	marshalBuf *bytes.Buffer,
	isManaged func(any) bool,
	trustRisk func([]any) bool,
) bool {
	marshalBuf.Reset()
	if err := json.NewEncoder(marshalBuf).Encode(expected); err != nil {
		return false
	}
	var normalized map[string]any
	if decodeHookObject(marshalBuf.Bytes(), &normalized) != nil {
		return false
	}
	groups, err := hookGroups(events, event)
	if err != nil || (trustRisk != nil && trustRisk(groups)) {
		return false
	}
	found := false
	managedCount := 0
	for _, g := range groups {
		if reflect.DeepEqual(g, normalized) {
			found = true
		}
		managedCount += countManagedHandlersInGroup(g, isManaged)
	}
	return found && managedCount == 1
}

func countManagedHandlersInGroup(rawGroup any, isManaged func(any) bool) int {
	group, ok := rawGroup.(map[string]any)
	if !ok {
		return 0
	}
	handlers, _ := group["hooks"].([]any)
	count := 0
	for _, handler := range handlers {
		if isManaged(handler) {
			count++
		}
	}
	return count
}
