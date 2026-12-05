---@meta

---@class RexServerHandle
---@field call fun(method: string, args?: table): table?, string?
---@field session table<string, fun(args?: table): table?, string?>
---@field block { call: fun(creator: string, method: string, args?: table): table?, string? }

---@class RexGlobal
---@field action fun(spec: table)
---@field bind fun(key: string, action: string|function, args?: table)
---@field call fun(method: string, args?: table): table?, string?
---@field exec fun(argv: string[], opts?: table): table?, string?
---@field block { call: fun(creator: string, method: string, args?: table): table?, string? }
---@field session table<string, fun(args?: table): table?, string?>
---@field client { queue: fun(name: string, args?: table) }
---@field layout { block: fun(spec: table): table }
---@field ui { pick: fun(opts: table): any, string?, string?, input: fun(opts: table): string?, string?, string? }
---@field servers fun(): string[]
---@field server fun(label: string): RexServerHandle
---@field json { encode: fun(value: any, opts?: table): string?, string?, decode: fun(text: string): any, string? }
---@field log fun(level_or_msg: string, msg?: string)

---@type RexGlobal
rex = rex
