import source from '../../../core-daemon/internal/rpc/write_contract.json'

type Obj = Record<string, unknown>
type Rule = (v: unknown) => boolean
type Command = (typeof source)[keyof typeof source]
type Shape = Command['params'] | Command['results'][number]
const object = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v)
const uint = (v: unknown) => Number.isSafeInteger(v) && (v as number) >= 0
const rules: Record<string, Rule> = {
  snapshot: v => object(v) && object(v.settings) && uint(v.snapshotRevision) && uint(v.configRevision)
    && object(v.status) && v.snapshotRevision === v.status.statusRevision,
  uint, object, string: v => typeof v === 'string', text: v => typeof v === 'string' && v.trim() !== '',
  bool: v => typeof v === 'boolean', true: v => v === true, false: v => v === false,
  strings: v => Array.isArray(v) && v.every(s => typeof s === 'string')
}

function validator(shape: Shape): Rule {
  const fields = Object.entries(shape).map(([key, kind]) => {
    const field = key.replace(/\?$/, '')
    const allowed = kind.split('|')
    const check = rules[kind] ?? ((v: unknown) => allowed.includes(v as string))
    return (v: Obj) => field === '$' ? check(v) : (key !== field && v[field] === undefined) || check(v[field])
  })
  return v => object(v) && fields.every(check => check(v))
}

export const writes = new Map(Object.entries(source).map(([name, spec]) => {
  const alternatives = spec.results.map(validator)
  return [name, { request: validator(spec.params), result: (v: unknown) => alternatives.some(check => check(v)) }]
}))
