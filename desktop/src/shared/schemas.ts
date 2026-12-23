import { z } from 'zod'

export const rpcCallSchema = z.object({
  method: z.string().min(1).max(128),
  params: z.unknown().optional()
})

export const windowActionSchema = z.enum(['minimize', 'maximize', 'close', 'hide'])

export const openDialogSchema = z.object({
  mode: z.enum(['file', 'directory']),
  title: z.string().optional()
})

export const openExternalSchema = z.string().url()
