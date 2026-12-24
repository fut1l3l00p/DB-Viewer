# futileviewer 显示过滤器 DSL 规范

> 版本：v1.0（对应 `docs/plan-v2.1.md` §5.4）
> 适用范围：v0.1 显示过滤器的解析、校验、下推与流式求值契约。

## 1. 词法约定

输入是一个 UTF-8 字符串。空白字符（Unicode `White_Space`）分隔词法单元，但不出现在字符串和反引号标识符内部。所有关键字与运算符均为小写、区分大小写。

### 1.1 标识符

- 裸标识符：`[A-Za-z_][A-Za-z0-9_]*`，用于普通字段名。裸标识符与关键字冲突时必须使用反引号形式。
- 反引号标识符：`` ` `` 包围，可包含空格、中文、关键字等任意字符。反引号内支持两个转义：`\\` 表示 `\`，`` \` `` 表示反引号。
- 字段不能写成函数名（见第 2 节函数列表）；字段与函数名冲突时使用反引号字段。

### 1.2 字面量

| 类别 | 语法 | 说明 |
|---|---|---|
| 字符串 | `"..."` | 支持 `\"`、`\\`、`\n`、`\r`、`\t`、`\uHHHH`（4 位十六进制）转义；其余转义为语法错误 |
| 整数 | `-?[0-9]+` | 十进制有符号 64 位整数（`i64` 范围），超界为 `invalid_number` |
| 浮点 | `-?[0-9]+\.[0-9]+([eE][+-]?[0-9]+)?` | `f64`；必须带小数点，支持指数 |
| 布尔 | `true` / `false` | 类型为 `boolean` |
| 时间戳 | `YYYY-MM-DD` 或 `YYYY-MM-DDTHH:MM:SS[.fraction][Z\|±HH:MM]` | 必须是合法日历时间；无偏移时按当前显示时区解释，`Z` 或 `±HH:MM` 显式指定 UTC 偏移；仅日期时按当日 `00:00:00` 解释 |

`null` 不是字面量，空值判断只能用 `is null` / `is not null`。

### 1.3 诊断位置

词法/语法诊断的 `span_start`、`span_end` 是原始表达式中的 **UTF-8 字节偏移**，半开区间 `[span_start, span_end)`。校验诊断同样使用该偏移约定。

## 2. 形式语法（EBNF）

```ebnf
expr          = or_expr ;
or_expr       = and_expr { or_op and_expr } ;
or_op         = "||" | "or" ;
and_expr      = not_expr { and_op not_expr } ;
and_op        = "&&" | "and" ;
not_expr      = not_op not_expr | comparison ;
not_op        = "!" | "not" ;
comparison    = postfix [ comp_tail ] ;
comp_tail     = comp_op postfix
              | "in" "{" literal { "," literal } "}" ;
comp_op       = "==" | "eq" | "!=" | "ne"
              | "<" | "<=" | ">" | ">="
              | "contains" | "icontains"
              | "starts_with" | "ends_with" | "matches" ;
postfix       = primary [ "is" [ "not" ] "null" ] ;
primary       = literal | field | function_call | "(" expr ")" ;
function_call = func_name "(" expr ")" ;
func_name     = "len" | "lower" | "upper" | "ts" | "int" | "text" ;
field         = bare_ident | backtick_ident ;
literal       = string | integer | float | boolean | timestamp ;
```

补充约束：

- 所有函数当前均为严格一元函数，多于或少于 1 个参数报 `wrong_arity`。
- 比较/文本匹配运算符不可链式书写：`a == 1 == 2` 报 `chained_comparison`；需要时用括号分组。
- `in { ... }` 的集合至少包含一个字面量，空集合 `in {}` 报 `empty_set`。
- `is null` / `is not null` 不可与比较运算符同时出现在同一 `comparison` 节点；例如 `a is null == true` 报 `unexpected_token`。
- 不支持 `is_null()`、`=`、`!=` 之外的 SQL 风格空值函数或单等号；`=` 报 `unexpected_token`。

## 3. 运算符优先级

从高到低：

| 优先级 | 运算符 / 结构 | 结合性 | 说明 |
|---|---|---|---|
| 1 | `(...)`、函数调用、字面量、字段 | — | 基础表达式 |
| 2 | `is null`、`is not null` | 后缀 | 只作用于一个 `primary` |
| 3 | `==`/`eq`、`!=`/`ne`、`<`、`<=`、`>`、`>=`、`contains`、`icontains`、`starts_with`、`ends_with`、`matches`、`in {..}` | 非结合 | 结果类型为 `boolean` |
| 4 | `!` / `not` | 右结合 | 布尔取反，优先级低于比较，故 `not a == 1` 等价于 `not (a == 1)` |
| 5 | `&&` / `and` | 左结合 | 逻辑与，两侧必须为 `boolean` |
| 6 | `\|\|` / `or` | 左结合 | 逻辑或，两侧必须为 `boolean` |

## 4. 静态校验与严格类型语义

### 4.1 类型集合

语义类型：`null`、`integer`（SQLite `INTEGER` / `i64`）、`real`（SQLite `REAL` / `f64`）、`text`、`blob`、`timestamp`、`boolean`。

字段运行时类型按单元格实际 SQLite 存储类型判定（`CellValue` 的 `Null`/`Int`/`Float`/`Text`/`BlobRef`），不按 `declared_type` 或 `storage_affinity` 强制转换。`integer` 与 `real` 是不同类型。

### 4.2 严格类型规则

- 比较运算符、文本/正则运算符**不做隐式转换**。两操作数语义类型不一致时，该原子谓词对该行求值为 `false`，并把该行计入「类型不匹配」计数；同类型才执行比较。
- 字段值为 `NULL` 时，除 `is null` / `is not null` 外的谓词求值为 `false`，**不计入**类型不匹配。
- 类型不匹配按行去重计数：一行内任意原子谓词发生不匹配即计 1；`and`/`or` 的短路行为不得改变该计数。
- `and`/`or`/`not` 要求操作数为 `boolean`；能由静态 schema 判定的非布尔操作数在 `validate` 阶段报 `type_error`。
- 字符串与匹配运算符（`contains`、`icontains`、`starts_with`、`ends_with`、`matches`）要求左操作数和右操作数均为 `text`（`matches` 的右操作数必须是合法 Rust `regex` 模式）；模式非法报 `invalid_regex`。
- `in {..}` 对每个集合元素按严格相等比较；字段为 `NULL` 时为 `false`；非空值与集合中**没有任何**元素类型相同则计 1 次类型不匹配。
- 时间戳比较在统一 UTC 时间轴上完成（纳秒精度）。时间戳字面量按显示时区或显式偏移转换为该时间轴。`ts(field)` 要求字段在 Schema 中声明了 `semantic.kind == "timestamp"` 且 `epoch` 非空，否则校验报 `missing_semantic`；运行时字段必须为 `integer`/`real`，按其声明纪元换算，文本/空值分别按不匹配/空值规则处理。
- 布尔字面量只与 `boolean` 值比较；目前 `boolean` 主要来自比较结果，不隐式映射为 SQLite 整数 1/0。

### 4.3 显式转换函数

只有 `int()`、`text()` 允许显式类型转换，转换失败按类型不匹配处理（该行相关谓词为 `false` 并计数），不抛出异常：

| 函数 | 输入 | 输出与规则 |
|---|---|---|
| `len(x)` | `text` / `blob` | `integer`：`text` 返回 Unicode 标量个数（Rust `chars().count()`）；`blob` 返回字节长度 |
| `lower(x)` | `text` | `text`：Unicode 默认小写映射（Rust `to_lowercase`） |
| `upper(x)` | `text` | `text`：Unicode 默认大写映射（Rust `to_uppercase`） |
| `ts(x)` | 声明了时间戳语义的数值字段 | `timestamp`：按字段纪元换算 |
| `int(x)` | `integer` / `real` / `text` / `boolean` / `null` | `integer`：`integer` 原样；`real` 向零截断并检查 `i64` 范围；`text` 去除首尾空白后按十进制 `i64` 解析；`boolean` 映射 `0`/`1`；`null` 传播为 `null`；`blob` 或解析失败为不匹配 |
| `text(x)` | `text` / `integer` / `real` / `boolean` / `null` | `text`：`text` 原样；整数/浮点输出规范十进制表示；`boolean` 输出 `"true"`/`"false"`；`null` 传播为 `null`；`blob` 为不匹配 |

除表中显式说明外，所有函数在入参为 `NULL` 时传播 `NULL`，不产生类型不匹配；谓词最终遇到 `NULL` 时按第 4.2 节求值为 `false`。

## 5. 下推与流式求值契约

### 5.1 执行流水线

1. 词法/语法分析生成 AST；语法错误返回带字节跨度的诊断。
2. 按 `DatasetSchema` 校验字段存在性、函数/运算符类型与正则合法性，返回 `FilterValidation`（`valid`、`pushdown_supported`、`diagnostics`）。
3. 将表达式拆分为可证明等价下推的原子谓词/合取项与其余部分：可下推部分编译为参数化 SQL `WHERE`（标识符用双引号转义，值一律绑定参数，禁止字符串拼接），其余部分按行流式求值。
4. 分区规则：`and` 两侧均可下推才整体下推；`or`/`not` 仅在子表达式全部可下推时可下推；混合表达式只下推可证明等价的最外层合取项。

### 5.2 下推映射与等价要求

字段必须在 Schema 中标记 `pushdown: true` 才允许参与下推。

| DSL | 下推实现 | 等价要求 |
|---|---|---|
| 字段与同类型字面量 `== != < <= > >=` | `typeof("f") = 'integer' \| 'real' \| 'text'` 类型守卫 + 参数化 SQL 比较（`CASE` 表达式同时输出不匹配标志列） | 类型守卫必须阻止 SQLite 隐式类型转换；`NULL` 结果在 `WHERE` 中为假 |
| `contains` | `typeof("f") = 'text' AND instr("f", ?) > 0` | **不得使用 `LIKE`**，避免 SQLite `LIKE` 仅对 ASCII 忽略大小写和通配符转义差异 |
| `icontains` | 注册的 Rust UDF `futileviewer_icontains(field, pattern) = 1` | 与流式求值共用同一 Rust Unicode 小写包含实现 |
| `starts_with` / `ends_with` | 注册的 Rust UDF `futileviewer_starts_with` / `futileviewer_ends_with` = 1 | 与流式求值共用同一 Rust 实现（空串前缀/后缀语义一致） |
| `matches` | 注册的 Rust UDF `futileviewer_regex(pattern, field) = 1`，使用 `regex` crate 并在 Rust 侧编译/缓存模式 | 语法为 Rust `regex`；非法模式在 `validate` 阶段报 `invalid_regex`；UDF 执行需有模式长度/匹配资源上限 |
| `in {..}` | 集合内所有字面量同类型且与字段类型兼容时：类型守卫 + `"f" IN (?, ...)` | 集合含混合类型、布尔或时间戳字面量时退回流式求值 |
| `is null` / `is not null` | `"f" IS NULL` / `"f" IS NOT NULL` | 任意存储类型均等价，不产生不匹配计数 |
| `ts(field)` 与时间戳字面量比较 | 按字段声明的纪元把字面量换算为该字段原生数值，再套用数值类型守卫与比较 | 仅当纪元换算可精确表达且字段 `pushdown: true` 时下推；否则流式 |
| `len` / `lower` / `upper` / `int` / `text`、布尔比较、`pushdown: false` 字段 | 不下推，流式求值 | 这些构造的 Unicode/转换语义与 SQLite 内置函数不完全一致 |

### 5.3 差分测试不变量

对任意合成数据集、任意合法过滤表达式，必须同时验证三种执行路径：

1. **仅流式**（禁用下推）；
2. **仅下推**（能下推的部分全部下推，其余禁用或断言不可下推）；
3. **混合**（默认生产路径）。

三条路径必须产生完全一致的：

- 命中的 rowid 集合与排序后的结果顺序；
- 精确行数统计；
- 类型不匹配行数计数。

`tests/dsl_cases.json` 中的 `differential_eval` 用例给出数据集、表达式、`expected_row_ids`、可选的 `expected_type_mismatch_count`，以及 `pushdown_expected`（整条表达式是否应完全下推）。若某个构造无法满足上述等价性，必须将其标记为不可下推并退回流式求值。

## 6. 诊断错误类别

| `kind` | 阶段 | 含义 |
|---|---|---|
| `unterminated_string` | 词法 | 字符串字面量缺少结束引号 |
| `unterminated_identifier` | 词法 | 反引号标识符缺少结束反引号 |
| `invalid_escape` | 词法 | 字符串中的非法转义序列 |
| `invalid_number` | 词法 | 非法数字或整数越界 |
| `invalid_timestamp` | 词法/校验 | 时间戳字面量非法日历时间或格式错误 |
| `missing_operand` | 语法 | 运算符后缺少表达式 |
| `empty_set` | 语法 | `in {}` 为空集合 |
| `unexpected_token` | 语法 | 出现了不符合语法的词法单元（含单等号 `=`） |
| `unmatched_paren` | 语法 | 括号不匹配 |
| `chained_comparison` | 语法 | 未加括号的链式比较 |
| `unknown_field` | 校验 | 字段不在 Dataset Schema 中 |
| `unknown_function` | 校验 | 未知函数名 |
| `wrong_arity` | 校验 | 函数实参个数不为 1 |
| `type_error` | 校验 | 运算符/函数操作数类型静态不合法 |
| `missing_semantic` | 校验 | `ts(field)` 使用的字段没有时间戳语义 |
| `invalid_regex` | 校验 | `matches` 模式不是合法 Rust 正则 |
