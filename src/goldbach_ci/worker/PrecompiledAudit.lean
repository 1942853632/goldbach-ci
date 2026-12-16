import Lean
import Lean.Util.FoldConsts

open Lean

/- This controller-owned program reads serialized data without importing submitted
modules or loading their environment extensions. It runs inside the Worker sandbox. -/
structure AuditJob where
  module : String
  source : System.FilePath
  destination : System.FilePath
  imports : Array String
  deriving FromJson

structure AuditRequest where
  jobs : Array AuditJob
  deriving FromJson

private def mathematicalExtensions : Array String := #[
  "_private.Lean.Namespace.0.Lean.namespacesExt",
  "Lean.protectedExt", "Lean.declRangeExt", "Lean.docStringExt",
  "_private.Lean.DocString.Extension.0.Lean.moduleDocExt",
  "_private.Lean.Util.CollectAxioms.0.Lean.exportedAxiomsExt",
  "_private.Lean.OriginalConstKind.0.Lean.privateConstKindsExt",
  "_private.Lean.ExtraModUses.0.Lean.extraModUses",
  "Lean.deprecatedModuleExt", "Lean.noncomputableExt",
  "Lean.auxRecExt", "_private.Lean.AuxRecursor.0.Lean.sparseCasesOnExt",
  "Lean.noConfusionExt", "Lean.classExtension", "reducibilityCore",
  "reducibilityExtra", "recExt", "Lean.projectionFnInfoExt",
  "_private.Lean.Structure.0.Lean.structureExt",
  "Lean.Meta.Match.Extension.extension", "Lean.Meta.instanceExtension",
  "Lean.backwardDefeqAttr", "Lean.defeqAttr", "Lean.Meta.simpExtension",
  "Lean.Meta.completionBlackListExt", "Lean.Elab.Term.elabAsElim",
  "Lean.Elab.Structural.eqnInfoExt", "Lean.Elab.WF.eqnInfoExt",
  "Lean.Meta.Grind.grindExt"
]

/- These are compiler caches and replacement tables, including entries generated
for ordinary recursive definitions. None is retained in accepted artifacts. -/
private def compilerExtensions : Array String := #[
  "_private.Lean.Compiler.ModPkgExt.0.Lean.modPkgExt",
  "Lean.IR.declMapExt", "Lean.Compiler.inlineAttrs",
  "Lean.Compiler.implementedByAttr",
  "Lean.Compiler.LCNF.baseExt", "Lean.Compiler.LCNF.monoExt",
  "Lean.Compiler.LCNF.impureSigExt", "Lean.Compiler.LCNF.monoTypeExt",
  "_private.Lean.Compiler.LCNF.Specialize.0.Lean.Compiler.LCNF.Specialize.specCacheExt",
  "Lean.Compiler.LCNF.UnreachableBranches.functionSummariesExt",
  "_private.Lean.Compiler.LCNF.MonoTypes.0.Lean.Compiler.LCNF.trivialStructureInfoExt",
  "_private.Lean.Compiler.LCNF.ToImpureType.0.Lean.Compiler.LCNF.impureTypeExt",
  "_private.Lean.Compiler.LCNF.ToImpureType.0.Lean.Compiler.LCNF.impureTrivialStructureInfoExt",
  "_private.Lean.Compiler.LCNF.ToImpureType.0.Lean.Compiler.LCNF.ctorLayoutExt"
]

private def forbiddenReference (name : Name) : Bool :=
  let components := name.toString.splitOn "."
  let root := components.head!
  #["IO", "EIO", "BaseIO", "Meta", "Elab", "Lake", "System",
    "FS", "Process"].contains root ||
    components.any (#["sorryAx", "ofReduceBool", "ofReduceNat", "reduceBool",
      "reduceNat", "native_decide", "bv_decide"].contains ·)

private def failure (job : AuditJob) (code diagnostic : String) : Json :=
  Json.mkObj [("ok", toJson false), ("module", toJson job.module),
    ("error_code", toJson code), ("diagnostic", toJson diagnostic)]

@[noinline]
private def auditJob (job : AuditJob) (regions : IO.Ref (Array CompactedRegion)) : IO Json := do
  let hasServer ← (job.source.addExtension "server").pathExists
  let hasPrivate ← (job.source.addExtension "private").pathExists
  unless hasServer == hasPrivate do
    return failure job "precompiled_artifact_missing" "module parts disagree with the compiled header"
  let paths := if hasServer then
    #[job.source, job.source.addExtension "server", job.source.addExtension "private"]
    else #[job.source]
  let parts ← readModuleDataParts paths
  regions.modify (· ++ parts.map (·.2))
  let some (header, _) := parts[0]? |
    return failure job "precompiled_cache_unusable" "empty compiled module"
  unless header.isModule == hasServer do
    return failure job "precompiled_artifact_missing" "module parts disagree with the compiled header"
  let some (last, _) := parts.back? |
    return failure job "precompiled_cache_unusable" "empty compiled module"
  let expected := (job.imports.push "Init").toList.eraseDups
  let actual := last.imports.map (·.module.toString) |>.toList.eraseDups
  unless actual.all expected.contains && expected.all actual.contains do
    return failure job "precompiled_import_mismatch"
      s!"compiled imports {actual} disagree with source imports {expected}"
  let removed := parts.flatMap fun (data, _) =>
    data.constants.filter fun c => c.isUnsafe || c.isPartial
  let removedNames := removed.foldl (fun s c => s.insert c.name) ({} : NameSet)
  let privateConstants := last.constants.foldl
    (fun declarations c => declarations.insert c.name c) ({} : NameMap ConstantInfo)
  for (data, _) in parts do
    unless data.imports.all (fun imp => expected.contains imp.module.toString) do
      return failure job "precompiled_import_mismatch" "a module view contains an undeclared import"
    unless data.constNames == data.constants.map (·.name) do
      return failure job "precompiled_cache_unusable" "compiled declaration names disagree with entries"
    for (name, entries) in data.entries do
      unless entries.isEmpty || mathematicalExtensions.contains name.toString ||
          compilerExtensions.contains name.toString do
        return failure job "precompiled_policy_violation" s!"unsupported environment extension {name}"
    for c in data.constants do
      if c.isUnsafe || c.isPartial then continue
      if c matches .axiomInfo _ | .opaqueInfo _ then
        -- Lean's exported/server views erase proof and definition bodies. Require
        -- the complete private view to supply the matching checked declaration.
        let backed := match privateConstants.find? c.name with
          | some full =>
            (full matches .thmInfo _ | .defnInfo _) &&
              !full.isUnsafe && !full.isPartial &&
              full.type == c.type && full.levelParams == c.levelParams
          | none => false
        unless backed do
          return failure job "precompiled_policy_violation" s!"declaration without checked body {c.name}"
      for dep in c.getUsedConstantsAsSet do
        if removedNames.contains dep || forbiddenReference dep then
          return failure job "precompiled_policy_violation" s!"unsupported dependency {dep} in {c.name}"
  let destinations := paths.mapIdx fun index _ =>
    if index == 0 then job.destination
    else if index == 1 then job.destination.addExtension "server"
    else job.destination.addExtension "private"
  let sanitized := parts.mapIdx fun index (data, _) =>
    let constants := data.constants.filter fun c => !c.isUnsafe && !c.isPartial
    (destinations[index]!, ({ data with
      constants, constNames := constants.map (·.name), extraConstNames := #[],
      entries := data.entries.filter fun (name, _) =>
        !compilerExtensions.contains name.toString } : ModuleData))
  if let some parent := job.destination.parent then IO.FS.createDirAll parent
  saveModuleDataParts job.module.toName sanitized
  return Json.mkObj [("ok", toJson true), ("module", toJson job.module),
    ("removed_compiler_declarations", toJson removed.size)]

@[noinline]
private unsafe def releaseRegions (regions : IO.Ref (Array CompactedRegion)) : IO Unit := do
  let mapped ← regions.get
  regions.set #[]
  for region in mapped.reverse do region.free

def main (args : List String) : IO UInt32 := do
  let [requestFile] := args | throw <| IO.userError "expected one audit request path"
  let request : AuditRequest ← IO.ofExcept <| fromJson? (← IO.ofExcept <|
    Json.parse (← IO.FS.readFile requestFile))
  for job in request.jobs do
    let regions ← IO.mkRef #[]
    let ok ← try
      let result ← try auditJob job regions catch error =>
        pure <| failure job "precompiled_cache_unusable" error.toString
      IO.println result.compress
      pure ((result.getObjValAs? Bool "ok").toOption.getD false)
    finally
      unsafe releaseRegions regions
    unless ok do return 1
  return 0
