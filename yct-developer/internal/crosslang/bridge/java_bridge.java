import com.sun.source.tree.*;
import com.sun.source.util.*;
import javax.tools.*;
import java.io.*;
import java.net.URI;
import java.util.*;

public class Phase3AstBridge {
  static final class Source extends SimpleJavaFileObject {
    final String text;
    Source(String text) { super(URI.create("string:///Input.java"), JavaFileObject.Kind.SOURCE); this.text = text; }
    public CharSequence getCharContent(boolean ignore) { return text; }
  }
  static String esc(String s) { return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n"); }
  static final class ArchitectureScanner extends TreePathScanner<Void, Void> {
    final CompilationUnitTree unit;
    final Trees trees;
    final List<String> facts;
    final String path;
    final String sourcePath;
    final Map<String, String> imports = new HashMap<>();
    final Set<Object> constants = new HashSet<>();
    final Map<String, List<Site>> dispatches = new LinkedHashMap<>();
    ClassTree currentClass;
    MethodTree currentMethod;

    static final class Site {
      final Tree node;
      final MethodTree method;
      final ClassTree owner;
      final String selector;
      final SortedSet<String> values;
      Site(Tree n, MethodTree m, ClassTree c, String s, SortedSet<String> v) {
        node = n; method = m; owner = c; selector = s; values = v;
      }
    }
    static final class PathWrites {
      final String selector, role;
      final Tree anchor;
      final Map<String, List<String>> writes = new LinkedHashMap<>();
      PathWrites(String s, String r, Tree a) { selector = s; role = r; anchor = a; }
    }
    final Map<MethodTree, List<PathWrites>> paths = new LinkedHashMap<>();

    ArchitectureScanner(CompilationUnitTree u, Trees t, List<String> f, String p) {
      unit = u; trees = t; facts = f; sourcePath = p; path = "/" + p.toLowerCase(Locale.ROOT).replace('\\', '/');
      for (ImportTree imp : u.getImports()) {
        String qualified = imp.getQualifiedIdentifier().toString();
        imports.put(qualified.substring(qualified.lastIndexOf('.') + 1), qualified);
      }
      new TreeScanner<Void, Void>() {
        public Void visitVariable(VariableTree n, Void unused) {
          if (n.getModifiers().getFlags().contains(javax.lang.model.element.Modifier.FINAL)
              && n.getName().toString().equals(n.getName().toString().toUpperCase(Locale.ROOT))
              && unwrap(n.getInitializer()) instanceof LiteralTree) constants.add(((LiteralTree) unwrap(n.getInitializer())).getValue());
          return super.visitVariable(n, unused);
        }
      }.scan(u, null);
    }
    static ExpressionTree unwrap(ExpressionTree n) {
      while (n instanceof ParenthesizedTree) n = ((ParenthesizedTree) n).getExpression();
      return n;
    }
    static String expression(ExpressionTree n) {
      n = unwrap(n);
      if (n instanceof IdentifierTree || n instanceof LiteralTree) return n.toString();
      if (n instanceof MemberSelectTree) {
        MemberSelectTree m = (MemberSelectTree) n;
        String base = expression(m.getExpression());
        return base.isEmpty() ? "" : base + "." + m.getIdentifier();
      }
      if (n instanceof ArrayAccessTree) {
        ArrayAccessTree a = (ArrayAccessTree) n;
        String base = expression(a.getExpression()), key = expression(a.getIndex());
        return base.isEmpty() || key.isEmpty() ? "" : base + "[" + key + "]";
      }
      return "";
    }
    static String field(ExpressionTree n) {
      n = unwrap(n);
      if (n instanceof IdentifierTree) return ((IdentifierTree) n).getName().toString();
      if (n instanceof MemberSelectTree) return ((MemberSelectTree) n).getIdentifier().toString();
      return "";
    }
    static boolean state(ExpressionTree n) {
      String key = field(n).toLowerCase(Locale.ROOT).replace("_", "");
      for (String suffix : Arrays.asList("state", "status", "phase", "stage", "lifecycle")) if (key.endsWith(suffix)) return true;
      return false;
    }
    boolean raw(ExpressionTree n) {
      n = unwrap(n);
      if (!(n instanceof LiteralTree)) return false;
      Object value = ((LiteralTree) n).getValue();
      if (constants.contains(value)) return false;
      if (value instanceof Number) {
        double number = ((Number) value).doubleValue();
        return number < 100 || number > 599;
      }
      return value instanceof String;
    }
    long line(Tree node) { return unit.getLineMap().getLineNumber(trees.getSourcePositions().getStartPosition(unit, node)); }
    static String json(String value) {
      StringBuilder encoded = new StringBuilder();
      for (int i = 0; i < value.length(); i++) {
        char c = value.charAt(i);
        if (c == '"' || c == '\\') encoded.append('\\').append(c);
        else if (c < 32) encoded.append(String.format("\\u%04x", (int) c));
        else encoded.append(c);
      }
      return encoded.toString();
    }
    void add(String kind, Tree node, String symbol, String detail, int methods) {
      if (detail.length() > 900) detail = detail.substring(0, 900);
      facts.add("{\"kind\":\"architecture-" + kind + "\",\"file\":\"" + json(sourcePath) + "\",\"symbol\":\"" + json(symbol) + "\",\"line\":" + line(node)
          + ",\"methods\":" + methods + ",\"detail\":\"" + json(detail) + "\"}");
    }
    String symbol() {
      return (currentClass == null ? "" : currentClass.getSimpleName().toString())
          + (currentMethod == null ? "" : "." + currentMethod.getName());
    }
    boolean boundary() {
      String cls = currentClass == null ? "" : currentClass.getSimpleName().toString().toLowerCase(Locale.ROOT);
      for (String word : Arrays.asList("adapter", "repository", "service")) if (cls.contains(word) || path.contains("/" + word)) return true;
      return false;
    }
    boolean core() {
      if (currentClass == null) return false;
      String cls = currentClass.getSimpleName().toString().toLowerCase(Locale.ROOT);
      if (cls.contains("controller") || cls.contains("domain") || path.contains("/domain/") || path.contains("/core/")) return true;
      for (AnnotationTree annotation : currentClass.getModifiers().getAnnotations()) {
        String type = annotation.getAnnotationType().toString();
        if (type.endsWith("Controller")) return true;
      }
      return false;
    }
    boolean infrastructure(Tree type, boolean declaredType) {
      if (type == null) return false;
      String name = type.toString();
      int generic = name.indexOf('<');
      if (generic >= 0) name = name.substring(0, generic);
      int dot = name.indexOf('.');
      String root = dot < 0 ? name : name.substring(0, dot);
      String qualified = imports.containsKey(root) ? imports.get(root) + name.substring(root.length()) : name;
      if (!qualified.contains(".")) return false;
      boolean typeReference = imports.containsKey(root) || declaredType && name.contains(".");
      return Arrays.asList("org.springframework.jdbc.core.JdbcTemplate", "javax.persistence.EntityManager", "jakarta.persistence.EntityManager",
          "javax.sql.DataSource", "java.sql.Connection", "java.net.http.HttpClient", "java.net.HttpURLConnection",
          "org.springframework.web.client.RestTemplate", "org.springframework.web.reactive.function.client.WebClient").contains(qualified)
          || typeReference && (Arrays.asList(qualified.split("\\.")).contains("infrastructure") || Arrays.asList(qualified.split("\\.")).contains("adapters"));
    }
    public Void visitClass(ClassTree n, Void unused) {
      ClassTree before = currentClass;
      MethodTree methodBefore = currentMethod;
      currentClass = n; currentMethod = null;
      if (n.getKind() == Tree.Kind.INTERFACE) {
        int count = 0;
        for (Tree member : n.getMembers()) if (member instanceof MethodTree) {
          MethodTree method = (MethodTree) member;
          Set<javax.lang.model.element.Modifier> flags = method.getModifiers().getFlags();
          if (method.getBody() == null && !flags.contains(javax.lang.model.element.Modifier.STATIC) && !flags.contains(javax.lang.model.element.Modifier.PRIVATE)) count++;
        }
        if (count > 0) add("native-interface-bloat", n, symbol(), "explicit interface " + n.getSimpleName() + " declares " + count + " abstract methods", count);
      }
      super.visitClass(n, unused);
      currentClass = before; currentMethod = methodBefore;
      return null;
    }
    public Void visitMethod(MethodTree n, Void unused) {
      MethodTree before = currentMethod; currentMethod = n;
      super.visitMethod(n, unused);
      currentMethod = before;
      return null;
    }
    public Void visitVariable(VariableTree n, Void unused) {
      if (core() && infrastructure(n.getType(), true)) add("native-cross-layer", n, symbol(), "core declaration directly binds concrete HTTP/storage type " + n.getType() + " as " + n.getName(), 0);
      return super.visitVariable(n, unused);
    }
    public Void visitNewClass(NewClassTree n, Void unused) {
      if (core() && infrastructure(n.getIdentifier(), true)) add("native-cross-layer", n, symbol(), "core declaration constructs concrete dependency " + n.getIdentifier(), 0);
      return super.visitNewClass(n, unused);
    }
    public Void visitMethodInvocation(MethodInvocationTree n, Void unused) {
      if (core() && n.getMethodSelect() instanceof MemberSelectTree) {
        ExpressionTree receiver = ((MemberSelectTree) n.getMethodSelect()).getExpression();
        if (infrastructure(receiver, false)) add("native-cross-layer", n, symbol(), "core declaration directly invokes " + n.getMethodSelect(), 0);
      }
      return super.visitMethodInvocation(n, unused);
    }
    public Void visitBinary(BinaryTree n, Void unused) {
      if (boundary() && (n.getKind() == Tree.Kind.EQUAL_TO || n.getKind() == Tree.Kind.NOT_EQUAL_TO)) {
        if (state(n.getLeftOperand()) && raw(n.getRightOperand())) add("state-magic", n.getRightOperand(), symbol(), "state comparison " + expression(n.getLeftOperand()) + " uses raw " + n.getRightOperand(), 0);
        if (state(n.getRightOperand()) && raw(n.getLeftOperand())) add("state-magic", n.getLeftOperand(), symbol(), "state comparison " + expression(n.getRightOperand()) + " uses raw " + n.getLeftOperand(), 0);
      }
      return super.visitBinary(n, unused);
    }
    public Void visitAssignment(AssignmentTree n, Void unused) {
      if (boundary() && state(n.getVariable()) && raw(n.getExpression())) add("state-magic", n.getExpression(), symbol(), "state write " + expression(n.getVariable()) + " uses raw " + n.getExpression(), 0);
      return super.visitAssignment(n, unused);
    }
    static String[] equality(ExpressionTree test) {
      test = unwrap(test);
      if (!(test instanceof BinaryTree) || test.getKind() != Tree.Kind.EQUAL_TO) return null;
      BinaryTree b = (BinaryTree) test;
      for (ExpressionTree[] pair : Arrays.asList(new ExpressionTree[]{b.getLeftOperand(), b.getRightOperand()}, new ExpressionTree[]{b.getRightOperand(), b.getLeftOperand()})) {
        ExpressionTree value = unwrap(pair[1]);
        String key = expression(pair[0]);
        if (!key.isEmpty() && !(unwrap(pair[0]) instanceof LiteralTree) && value instanceof LiteralTree && ((LiteralTree) value).getValue() instanceof String) return new String[]{key, (String) ((LiteralTree) value).getValue()};
      }
      return null;
    }
    void dispatch(Tree node, String selector, SortedSet<String> values) {
      if (selector.isEmpty() || values.size() < 2) return;
      String key = selector + "\u0000" + values.toString();
      dispatches.computeIfAbsent(key, ignored -> new ArrayList<>()).add(new Site(node, currentMethod, currentClass, selector, values));
    }
    void path(String selector, String label, Tree anchor, List<? extends StatementTree> body) {
      String role = label.toLowerCase(Locale.ROOT);
      if (currentMethod == null || !Arrays.asList("retry", "live", "replay", "redrive", "resubmit").contains(role)) return;
      PathWrites record = new PathWrites(selector, role, anchor);
      Set<String> localNames = new HashSet<>();
      for (StatementTree statement : body) if (statement instanceof VariableTree) localNames.add(((VariableTree) statement).getName().toString());
      for (StatementTree statement : body) {
        if (statement instanceof ExpressionStatementTree) {
          ExpressionTree e = ((ExpressionStatementTree) statement).getExpression();
          if (e instanceof AssignmentTree) {
            AssignmentTree a = (AssignmentTree) e;
            String target = expression(a.getVariable()), value = expression(a.getExpression());
            String root = target.contains(".") ? target.substring(0, target.indexOf('.')) : target;
            if (state(a.getVariable()) && !target.isEmpty() && !value.isEmpty() && !localNames.contains(root)) record.writes.computeIfAbsent(target, ignored -> new ArrayList<>()).add(value);
          }
        }
        if (Arrays.asList(Tree.Kind.RETURN, Tree.Kind.THROW, Tree.Kind.BREAK, Tree.Kind.CONTINUE).contains(statement.getKind())) break;
      }
      paths.computeIfAbsent(currentMethod, ignored -> new ArrayList<>()).add(record);
    }
    public Void visitIf(IfTree n, Void unused) {
      TreePath parent = getCurrentPath().getParentPath();
      if (!(parent != null && parent.getLeaf() instanceof IfTree && ((IfTree) parent.getLeaf()).getElseStatement() == n)) {
        String selector = ""; SortedSet<String> values = new TreeSet<>();
        for (IfTree branch = n; branch != null;) {
          String[] pair = equality(branch.getCondition());
          if (pair == null) { values.clear(); break; }
          if (selector.isEmpty()) selector = pair[0];
          if (!selector.equals(pair[0])) { values.clear(); break; }
          values.add(pair[1]);
          branch = branch.getElseStatement() instanceof IfTree ? (IfTree) branch.getElseStatement() : null;
        }
        dispatch(n, selector, values);
      }
      String[] pair = equality(n.getCondition());
      if (pair != null) path(pair[0], pair[1], n, n.getThenStatement() instanceof BlockTree ? ((BlockTree) n.getThenStatement()).getStatements() : Arrays.asList(n.getThenStatement()));
      return super.visitIf(n, unused);
    }
    void switchFacts(Tree n, ExpressionTree selector, List<? extends CaseTree> cases) {
      SortedSet<String> values = new TreeSet<>();
      for (CaseTree branch : cases) {
        for (ExpressionTree test : branch.getExpressions()) {
          ExpressionTree value = unwrap(test);
          if (value instanceof LiteralTree && ((LiteralTree) value).getValue() instanceof String) {
            String label = (String) ((LiteralTree) value).getValue();
            values.add(label);
            List<? extends StatementTree> statements = branch.getStatements();
            if (statements != null && !statements.isEmpty()) {
              Tree.Kind last = statements.get(statements.size() - 1).getKind();
              if (last == Tree.Kind.BREAK || last == Tree.Kind.RETURN || last == Tree.Kind.THROW) path(expression(selector), label, branch, statements);
            } else if (branch.getBody() instanceof BlockTree) path(expression(selector), label, branch, ((BlockTree) branch.getBody()).getStatements());
          }
          if (boundary() && state(selector) && raw(value)) add("state-magic", value, symbol(), "state switch " + expression(selector) + " uses raw " + value, 0);
        }
      }
      dispatch(n, expression(selector), values);
    }
    public Void visitSwitch(SwitchTree n, Void unused) { switchFacts(n, n.getExpression(), n.getCases()); return super.visitSwitch(n, unused); }
    public Void visitSwitchExpression(SwitchExpressionTree n, Void unused) { switchFacts(n, n.getExpression(), n.getCases()); return super.visitSwitchExpression(n, unused); }

    boolean hasRegistry(Site site) {
      ExpressionTree selector;
      if (site.node instanceof IfTree) {
        BinaryTree test = (BinaryTree) unwrap(((IfTree) site.node).getCondition());
        selector = unwrap(test.getLeftOperand()) instanceof LiteralTree ? test.getRightOperand() : test.getLeftOperand();
      } else if (site.node instanceof SwitchTree) selector = ((SwitchTree) site.node).getExpression();
      else if (site.node instanceof SwitchExpressionTree) selector = ((SwitchExpressionTree) site.node).getExpression();
      else return false;
      final ExpressionTree dispatchKey = selector;
      class RegistryScan extends TreeScanner<Void, Void> {
        final Map<VariableTree, Set<String>> tables = new IdentityHashMap<>();
        final Set<VariableTree> reassigned = Collections.newSetFromMap(new IdentityHashMap<>());
        final List<MethodInvocationTree> calls = new ArrayList<>();

        VariableTree binding(ExpressionTree value, Tree at) {
          value = unwrap(value);
          String name;
          if (value instanceof MemberSelectTree) {
            MemberSelectTree member = (MemberSelectTree) value;
            if (site.owner == null || !expression(member.getExpression()).equals("this")) return null;
            name = member.getIdentifier().toString();
            for (Tree memberTree : site.owner.getMembers()) if (memberTree instanceof VariableTree
                && ((VariableTree) memberTree).getName().contentEquals(name)) return (VariableTree) memberTree;
            return null;
          }
          if (!(value instanceof IdentifierTree)) return null;
          name = ((IdentifierTree) value).getName().toString();
          for (TreePath p = TreePath.getPath(unit, at); p != null; p = p.getParentPath()) {
            Tree scope = p.getLeaf();
            List<? extends Tree> declarations = Collections.emptyList();
            if (scope instanceof BlockTree) declarations = ((BlockTree) scope).getStatements();
            else if (scope instanceof MethodTree) declarations = ((MethodTree) scope).getParameters();
            else if (scope instanceof LambdaExpressionTree) declarations = ((LambdaExpressionTree) scope).getParameters();
            else if (scope instanceof ClassTree) declarations = ((ClassTree) scope).getMembers();
            else if (scope instanceof ForLoopTree) declarations = ((ForLoopTree) scope).getInitializer();
            else if (scope instanceof EnhancedForLoopTree) declarations = Arrays.asList(((EnhancedForLoopTree) scope).getVariable());
            else if (scope instanceof CatchTree) declarations = Arrays.asList(((CatchTree) scope).getParameter());
            for (Tree declaration : declarations) if (declaration instanceof VariableTree
                && ((VariableTree) declaration).getName().contentEquals(name)) return (VariableTree) declaration;
          }
          return null;
        }
        VariableTree rootBinding(ExpressionTree value, Tree at) {
          value = unwrap(value);
          while (value instanceof MemberSelectTree || value instanceof ArrayAccessTree) {
            if (value instanceof MemberSelectTree) {
              MemberSelectTree member = (MemberSelectTree) value;
              if (expression(member.getExpression()).equals("this")) return binding(value, at);
              value = unwrap(member.getExpression());
            } else value = unwrap(((ArrayAccessTree) value).getExpression());
          }
          return binding(value, at);
        }
        VariableTree table(ExpressionTree value, Tree at, Set<VariableTree> seen) {
          VariableTree variable = binding(value, at);
          if (variable == null || !seen.add(variable)) return null;
          ExpressionTree init = unwrap(variable.getInitializer());
          if (init instanceof IdentifierTree || init instanceof MemberSelectTree) {
            return reassigned.contains(variable) ? null : table(init, variable, seen);
          }
          return tables.containsKey(variable) ? variable : null;
        }
        VariableTree selected(ExpressionTree value, Tree at, Set<VariableTree> seen) {
          value = unwrap(value);
          if (value instanceof MethodInvocationTree) {
            MethodInvocationTree lookup = (MethodInvocationTree) value;
            if (!(lookup.getMethodSelect() instanceof MemberSelectTree) || lookup.getArguments().size() != 1) return null;
            MemberSelectTree select = (MemberSelectTree) lookup.getMethodSelect();
            ExpressionTree key = lookup.getArguments().get(0);
            VariableTree keyBinding = rootBinding(key, lookup);
            if (select.getIdentifier().contentEquals("get") && expression(key).equals(site.selector)
                && keyBinding != null && keyBinding == rootBinding(dispatchKey, site.node)) {
              return table(select.getExpression(), lookup, new HashSet<>());
            }
            return null;
          }
          VariableTree alias = binding(value, at);
          if (alias == null || reassigned.contains(alias) || !seen.add(alias)) return null;
          return selected(alias.getInitializer(), alias, seen);
        }
        public Void visitVariable(VariableTree n, Void unused) {
          Tree type = n.getType();
          if (type instanceof ParameterizedTypeTree) {
            List<? extends Tree> arguments = ((ParameterizedTypeTree) type).getTypeArguments();
            if (arguments.size() != 2 || Arrays.asList("String", "Integer", "Long", "Boolean", "Double", "java.lang.String").contains(arguments.get(1).toString())) return super.visitVariable(n, unused);
            type = ((ParameterizedTypeTree) type).getType();
          }
          if (type != null && Arrays.asList("Map", "HashMap", "java.util.Map", "java.util.HashMap").contains(type.toString())) {
            Set<String> keys = new HashSet<>();
            tables.put(n, keys);
            if (n.getInitializer() instanceof MethodInvocationTree) {
              MethodInvocationTree init = (MethodInvocationTree) n.getInitializer();
              if (init.getMethodSelect().toString().equals("Map.of") || init.getMethodSelect().toString().equals("java.util.Map.of")) {
                for (int i = 0; i + 1 < init.getArguments().size(); i += 2) if (init.getArguments().get(i) instanceof LiteralTree) keys.add(String.valueOf(((LiteralTree) init.getArguments().get(i)).getValue()));
              }
            }
          }
          return super.visitVariable(n, unused);
        }
        public Void visitMethodInvocation(MethodInvocationTree n, Void unused) { calls.add(n); return super.visitMethodInvocation(n, unused); }
        public Void visitAssignment(AssignmentTree n, Void unused) { reassigned.add(binding(n.getVariable(), n)); return super.visitAssignment(n, unused); }
        public Void visitClass(ClassTree n, Void unused) { return null; }
        public Void visitLambdaExpression(LambdaExpressionTree n, Void unused) { return null; }
      }
      RegistryScan scan = new RegistryScan();
      if (site.owner != null) for (Tree member : site.owner.getMembers()) {
        if (member instanceof VariableTree) scan.scan(member, null);
      }
      if (site.owner != null) for (Tree member : site.owner.getMembers()) {
        if (member instanceof MethodTree && ((MethodTree) member).getReturnType() == null) {
          scan.scan(((MethodTree) member).getBody(), null);
        }
      }
      int methodCalls = scan.calls.size();
      if (site.method != null) scan.scan(site.method.getBody(), null);
      for (MethodInvocationTree call : scan.calls) if (call.getMethodSelect() instanceof MemberSelectTree) {
        MemberSelectTree select = (MemberSelectTree) call.getMethodSelect();
        VariableTree table = scan.table(select.getExpression(), call, new HashSet<>());
        if (select.getIdentifier().contentEquals("put") && call.getArguments().size() >= 2 && call.getArguments().get(0) instanceof LiteralTree && table != null) scan.tables.get(table).add(String.valueOf(((LiteralTree) call.getArguments().get(0)).getValue()));
      }
      for (MethodInvocationTree call : scan.calls.subList(methodCalls, scan.calls.size())) if (call.getMethodSelect() instanceof MemberSelectTree) {
        MemberSelectTree select = (MemberSelectTree) call.getMethodSelect();
        VariableTree table = scan.selected(select.getExpression(), call, new HashSet<>());
        if (table == null || !scan.tables.get(table).containsAll(site.values) || !(table.getType() instanceof ParameterizedTypeTree)) continue;
        List<? extends Tree> types = ((ParameterizedTypeTree) table.getType()).getTypeArguments();
        if (types.size() != 2) continue;
        Tree valueType = types.get(1);
        if (valueType instanceof ParameterizedTypeTree) valueType = ((ParameterizedTypeTree) valueType).getType();
        String handler = valueType.toString();
        handler = handler.substring(handler.lastIndexOf('.') + 1);
        String method = select.getIdentifier().toString();
        if (handler.endsWith("Handler") && Arrays.asList("apply", "handle").contains(method)
            || Arrays.asList("Function", "BiFunction", "UnaryOperator", "BinaryOperator").contains(handler) && method.equals("apply")
            || Arrays.asList("Consumer", "BiConsumer").contains(handler) && method.equals("accept")
            || handler.equals("Supplier") && method.equals("get")
            || handler.equals("Runnable") && method.equals("run")
            || handler.equals("Callable") && method.equals("call")
            || Arrays.asList("Predicate", "BiPredicate").contains(handler) && method.equals("test")) return true;
      }
      return false;
    }
    void finish() {
      for (List<Site> group : dispatches.values()) {
        List<Site> uncovered = new ArrayList<>();
        for (Site site : group) if (!hasRegistry(site)) uncovered.add(site);
        if (uncovered.size() >= 3) {
          Site first = uncovered.get(0);
          List<Long> lines = new ArrayList<>();
          for (Site site : uncovered) if (lines.size() < 12) lines.add(line(site.node));
          add("factory-registry-gap", first.node, first.method == null ? "module" : first.method.getName().toString(), uncovered.size() + " independent dispatch sites on " + first.selector + " with cases " + first.values + "; lines " + lines, 0);
        }
      }
      for (Map.Entry<MethodTree, List<PathWrites>> entry : paths.entrySet()) {
        List<PathWrites> records = entry.getValue();
        for (int i = 0; i < records.size(); i++) for (int j = i + 1; j < records.size(); j++) {
          PathWrites a = records.get(i), b = records.get(j);
          if (!a.selector.equals(b.selector) || Arrays.asList("retry", "live").contains(a.role) == Arrays.asList("retry", "live").contains(b.role)) continue;
          for (String target : a.writes.keySet()) {
            List<String> left = a.writes.get(target), right = b.writes.get(target);
            if (right == null || left.isEmpty() || right.isEmpty() || !left.get(left.size() - 1).equals(right.get(right.size() - 1))) continue;
            if (new HashSet<>(left).size() > 1 && right.size() == 1 || new HashSet<>(right).size() > 1 && left.size() == 1) add("transition-asymmetry", left.size() > right.size() ? b.anchor : a.anchor, entry.getKey().getName().toString(), a.selector + " paths " + a.role + "/" + b.role + " write " + target + " to the same terminal state but omit intermediate writes: " + left + " versus " + right, 0);
          }
        }
      }
    }
  }

  static byte[] readBoundedStdin(InputStream in, int maxBytes) throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    byte[] buf = new byte[8192];
    int total = 0;
    int n;
    while ((n = in.read(buf)) != -1) {
      total += n;
      if (total > maxBytes) {
        throw new IOException("stdin exceeds max source limit of " + maxBytes + " bytes");
      }
      out.write(buf, 0, n);
    }
    return out.toByteArray();
  }

  public static void main(String[] args) throws Exception {
    String source = new String(readBoundedStdin(System.in, 16 * 1024 * 1024), java.nio.charset.StandardCharsets.UTF_8);
    JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
    if (compiler == null) throw new IllegalStateException("system JavaCompiler unavailable");
    StandardJavaFileManager fm = compiler.getStandardFileManager(null, null, null);
    JavacTask task = (JavacTask) compiler.getTask(null, fm, null, Arrays.asList("-proc:none"), null, Arrays.asList(new Source(source)));
    Trees trees = Trees.instance(task);
    Iterable<? extends CompilationUnitTree> units = task.parse();
    List<String> facts = new ArrayList<>();
    for (CompilationUnitTree unit : units) {
      new TreePathScanner<Void, Void>() {
        boolean controller = false;
        int beans = 0;
        boolean qualifier = false;
        void add(String kind, Tree node, String symbol, String detail) {
          long line = unit.getLineMap().getLineNumber(trees.getSourcePositions().getStartPosition(unit, node));
          facts.add("{\"kind\":\"" + esc(kind) + "\",\"symbol\":\"" + esc(symbol) + "\",\"line\":" + line + ",\"detail\":\"" + esc(detail) + "\"}");
        }
        public Void visitClass(ClassTree node, Void p) {
          for (AnnotationTree a : node.getModifiers().getAnnotations()) {
            String n = a.getAnnotationType().toString();
            if (n.endsWith("RestController") || n.endsWith("Controller")) controller = true;
            if (n.endsWith("Autowired")) add("java-di-constructor-cycle", node, node.getSimpleName().toString(), "constructor injection edge in Spring source unit");
          }
          return super.visitClass(node, p);
        }
        public Void visitVariable(VariableTree node, Void p) {
          String t = node.getType() == null ? "" : node.getType().toString();
          if (controller && (t.contains("Repository") || t.contains("EntityManager") || t.contains("JdbcTemplate") || t.contains("DataSource"))) add("java-layer-direct-storage-access", node, node.getName().toString(), "controller directly owns a storage dependency");
          return super.visitVariable(node, p);
        }
        public Void visitMethod(MethodTree node, Void p) {
          boolean tx = false;
          String txAnnotation = "";
          for (AnnotationTree a : node.getModifiers().getAnnotations()) {
            String n = a.getAnnotationType().toString();
            if (n.endsWith("Transactional")) { tx = true; txAnnotation = a.toString(); }
            if (n.endsWith("Autowired")) add("java-di-constructor-cycle", node, node.getName().toString(), "constructor injection edge in Spring source unit");
            if (n.endsWith("Bean")) beans++;
            if (n.endsWith("Qualifier")) qualifier = true;
          }
          if (tx) {
            final boolean[] self = {false};
            new TreeScanner<Void, Void>() { public Void visitMemberSelect(MemberSelectTree m, Void q) { if (m.getExpression().toString().equals("this")) self[0] = true; return super.visitMemberSelect(m, q); } }.scan(node.getBody(), null);
            if (self[0]) add("java-tx-self-invocation", node, node.getName().toString(), "transactional method invokes through this");
            String body = node.getBody() == null ? "" : node.getBody().toString();
            if (body.contains("catch") && txAnnotation.matches(".*(REQUIRED|REQUIRES_NEW|NESTED).*")) add("java-tx-propagation-mismatch", node, node.getName().toString(), "transaction propagation and caught failure paths are inconsistent");
            if (body.contains("catch") && !body.contains("rollbackFor") && !body.contains("setRollbackOnly") && !body.contains("throw new")) add("java-tx-rollback-mismatch", node, node.getName().toString(), "transaction catches an exception without rollback evidence");
          }
          return super.visitMethod(node, p);
        }
        public Void visitCatch(CatchTree node, Void p) {
          String body = node.getBlock().toString();
          if (node.getBlock().getStatements().isEmpty() || (body.contains("getMessage()") && body.contains("new "))) add("java-error-empty-catch-cause-dropped", node, "catch", "catch block is empty or drops the original cause");
          return super.visitCatch(node, p);
        }
        public Void visitCompilationUnit(CompilationUnitTree node, Void p) {
          Void result = super.visitCompilationUnit(node, p);
          if (beans > 1 && !qualifier) facts.add("{\"kind\":\"java-di-ambiguous-binding\",\"symbol\":\"beans\",\"line\":1,\"detail\":\"multiple bean declarations have no qualifier evidence\"}");
          return result;
        }
        void finish() { if (beans > 1 && !qualifier) facts.add("{\"kind\":\"java-di-ambiguous-binding\",\"symbol\":\"beans\",\"line\":1,\"detail\":\"multiple bean declarations have no qualifier evidence\"}"); }
      }.scan(unit, null);
      if (args.length > 0) {
        try {
          List<String> architecture = new ArrayList<>();
          ArchitectureScanner scanner = new ArchitectureScanner(unit, trees, architecture, args[0]);
          scanner.scan(unit, null);
          scanner.finish();
          facts.addAll(architecture);
        } catch (RuntimeException error) {
          System.err.println("architecture AST unavailable: " + error.getMessage());
        }
      }
    }
    StringBuilder out = new StringBuilder("{\"runtime\":\"javac-CompilerTreeAPI\",\"facts\":[");
    for (int i = 0; i < facts.size(); i++) { if (i > 0) out.append(','); out.append(facts.get(i)); }
    out.append("]}");
    System.out.println(out);
  }
}
