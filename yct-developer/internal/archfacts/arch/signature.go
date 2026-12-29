package arch

import (
	"go/types"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts/model"
)

func SemanticSignature(sig *types.Signature) string {
	withoutNames := func(tuple *types.Tuple) *types.Tuple {
		var parameters []*types.Var
		for i := 0; i < tuple.Len(); i++ {
			parameter := tuple.At(i)
			parameters = append(parameters, types.NewVar(0, nil, "", parameter.Type()))
		}
		return types.NewTuple(parameters...)
	}
	// A signature's type parameters already belong to that signature. Their
	// constraints still form part of the function's exported semantics.
	var constraints strings.Builder
	for i := 0; i < sig.TypeParams().Len(); i++ {
		constraints.WriteByte('[')
		constraints.WriteString(model.TypeID(sig.TypeParams().At(i).Constraint()))
		constraints.WriteByte(']')
	}
	return constraints.String() + model.TypeID(types.NewSignatureType(nil, nil, nil, withoutNames(sig.Params()), withoutNames(sig.Results()), sig.Variadic()))
}

func ExportedTypeFacts(obj *types.TypeName) []string {
	name := model.TypeID(obj.Type())
	if iface, ok := obj.Type().Underlying().(*types.Interface); ok {
		iface.Complete()
		out := []string{name + " interface"}
		for i := 0; i < iface.NumMethods(); i++ {
			method := iface.Method(i)
			out = append(out, name+"."+method.Id()+" "+SemanticSignature(method.Signature()))
		}
		for i := 0; i < iface.NumEmbeddeds(); i++ {
			out = append(out, name+" embeds "+model.TypeID(iface.EmbeddedType(i)))
		}
		return out
	}
	return []string{name + " " + model.TypeID(obj.Type().Underlying())}
}
