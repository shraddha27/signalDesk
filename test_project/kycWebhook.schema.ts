import { z } from "zod";



export const KycWebhookSchema = z.object({
  event_id: z.string().uuid(),

  investor_id: z.string().min(1).max(100),

  new_status: z.enum([
    "approved",
    "rejected",
    "pending"
  ]),

  timestamp: z.string().datetime({ offset: true })
}).strict();