package analyzer

import (
	"go/ast"
	"go/constant"
	"go/token"
	"maps"
	"strconv"
)

func siblingConstantIndex(a *siblingGuardAnalysis, expr ast.Expr) (int64, bool) {
	if a.info != nil {
		if value := a.info.Types[expr].Value; value != nil && value.Kind() == constant.Int {
			index, ok := constant.Int64Val(value)
			return index, ok && index >= 0
		}
	}
	if lit, ok := ast.Unparen(expr).(*ast.BasicLit); ok && lit.Kind == token.INT {
		index, err := strconv.ParseInt(lit.Value, 0, 64)
		return index, err == nil && index >= 0
	}
	return 0, false
}

func siblingResolveSlice(v siblingGuardValue, env siblingGuardEnv) siblingGuardValue {
	if v.sliceKey != nil && env != nil {
		if backing, ok := env[v.sliceKey]; ok {
			backing.sliceKey = v.sliceKey
			backing.sliceOffset = v.sliceOffset
			backing.isSlice = v.isSlice || backing.isSlice
			backing.read = backing.read || v.read
			return backing
		}
	}
	return v
}

func siblingSliceExprValue(a *siblingGuardAnalysis, x *ast.SliceExpr, base siblingGuardValue, env siblingGuardEnv) siblingGuardValue {
	base = siblingResolveSlice(base, env)
	if x.Low == nil {
		return base
	}
	if low, ok := siblingConstantIndex(a, x.Low); ok && base.sliceOffset >= 0 {
		base.sliceOffset += low
		return base
	}
	base.sliceOffset = -1
	return base
}

func siblingElementAt(v siblingGuardValue, index int64) siblingGuardValue {
	if elem, ok := v.indexed[index]; ok {
		return elem
	}
	return *v.element
}

func siblingIndexValue(v siblingGuardValue, index int64, exact bool) siblingGuardValue {
	if v.element == nil {
		v.fields = nil
		return v
	}
	elem := *v.element
	if exact {
		elem = siblingElementAt(v, index)
	} else {
		for _, override := range v.indexed {
			elem = siblingJoinValue(elem, override, siblingGuardValue{})
		}
	}
	elem.read = elem.read || v.read
	return elem
}

func siblingAssign(a *siblingGuardAnalysis, lhs ast.Expr, value siblingGuardValue, env siblingGuardEnv) {
	siblingUpdateLocation(a, lhs, env, func(siblingGuardValue) siblingGuardValue { return value })
}

// Copy each updated path so a write in one branch does not change its siblings.
func siblingUpdateLocation(a *siblingGuardAnalysis, lhs ast.Expr, env siblingGuardEnv, update func(siblingGuardValue) siblingGuardValue) {
	switch x := ast.Unparen(lhs).(type) {
	case *ast.Ident:
		if x.Name != "_" {
			key := siblingBinding(a, x)
			env[key] = update(env[key])
		}
	case *ast.SelectorExpr:
		siblingUpdateLocation(a, x.X, env, func(base siblingGuardValue) siblingGuardValue {
			name := x.Sel.Name
			base.fields = maps.Clone(base.fields)
			if base.fields == nil {
				base.fields = make(map[string]siblingGuardValue, 1)
			}
			base.fields[name] = update(siblingSelectField(base, name))
			return base
		})
	case *ast.IndexExpr:
		index, exact := siblingConstantIndex(a, x.Index)
		targetExpr := x.X
		var sliceOffset int64
		for {
			sl, isSlice := ast.Unparen(targetExpr).(*ast.SliceExpr)
			if !isSlice {
				break
			}
			targetExpr = sl.X
			if sl.Low != nil {
				if low, ok := siblingConstantIndex(a, sl.Low); ok && sliceOffset >= 0 {
					sliceOffset += low
				} else {
					sliceOffset = -1
				}
			}
		}
		siblingUpdateLocation(a, targetExpr, env, func(base siblingGuardValue) siblingGuardValue {
			adjIdx, adjExact := index, exact
			if adjExact && base.sliceOffset >= 0 && sliceOffset >= 0 {
				adjIdx += base.sliceOffset + sliceOffset
			} else {
				adjExact = false
			}
			if base.sliceKey != nil {
				backing := siblingResolveSlice(base, env)
				updated := siblingUpdateIndex(backing, adjIdx, adjExact, update)
				updated.sliceKey = base.sliceKey
				updated.sliceOffset = base.sliceOffset
				updated.isSlice = true
				env[base.sliceKey] = updated
				return updated
			}
			return siblingUpdateIndex(base, adjIdx, adjExact, update)
		})
	case *ast.StarExpr:
		siblingUpdateLocation(a, x.X, env, update)
	}
}

func siblingSelectField(base siblingGuardValue, name string) siblingGuardValue {
	v, exists := base.fields[name]
	if !exists {
		v.read = base.read
	}
	return v
}

func siblingUpdateIndex(base siblingGuardValue, index int64, exact bool, update func(siblingGuardValue) siblingGuardValue) siblingGuardValue {
	if base.element == nil {
		return base
	}
	base.indexed = maps.Clone(base.indexed)
	if exact {
		if base.indexed == nil {
			base.indexed = make(map[int64]siblingGuardValue, 1)
		}
		base.indexed[index] = update(siblingIndexValue(base, index, true))
		return base
	}
	// An unknown index may overwrite any element, not necessarily every element.
	for i, elem := range base.indexed {
		base.indexed[i] = siblingJoinValue(elem, update(elem), siblingGuardValue{})
	}
	elem := siblingJoinValue(*base.element, update(*base.element), siblingGuardValue{})
	base.element = &elem
	return base
}

func joinSiblingElements(out *siblingGuardValue, left, right siblingGuardValue) {
	if left.element == nil || right.element == nil {
		return
	}
	if left.sliceKey != nil && left.sliceKey == right.sliceKey && left.sliceOffset == right.sliceOffset {
		out.sliceKey = left.sliceKey
		out.sliceOffset = left.sliceOffset
		out.isSlice = left.isSlice && right.isSlice
	}
	// A predicate about one element is not evidence about all elements.
	cond := siblingGuardValue{}
	elem := siblingJoinValue(*left.element, *right.element, cond)
	out.element = &elem
	if len(left.indexed)+len(right.indexed) == 0 {
		return
	}
	out.indexed = make(map[int64]siblingGuardValue, len(left.indexed)+len(right.indexed))
	for i, value := range left.indexed {
		out.indexed[i] = siblingJoinValue(value, siblingElementAt(right, i), cond)
	}
	for i, value := range right.indexed {
		if _, exists := left.indexed[i]; !exists {
			out.indexed[i] = siblingJoinValue(*left.element, value, cond)
		}
	}
}
