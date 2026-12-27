import { Request, Response } from "express";
import { KycWebhookSchema } from "./kycWebhook.schema";

export type KycStatus =
  | "approved"
  | "rejected"
  | "pending";

export interface KycWebhookPayload {
  event_id: string;
  investor_id: string;
  new_status: KycStatus;
  timestamp: string;
}

export interface KycWebhookRepository {
  saveEvent(event: KycWebhookPayload): Promise<boolean>;
}

export class KycWebhookController {
  constructor(
    private readonly repository: KycWebhookRepository
  ) {}

  handle = async (
    req: Request,
    res: Response
  ): Promise<void> => {

    const validation = KycWebhookSchema.safeParse(req.body);

    if (!validation.success) {
      res.status(400).json({
        error: "Invalid webhook payload"
      });
      return;
    }

    try {
      // Persist the event before acknowledging delivery.
      await this.repository.saveEvent(validation.data);

      res.status(200).json({
        message: "Webhook accepted"
      });

    } catch (error) {
      console.error("Webhook persistence failed", error);

      // Provider can retry because event was not durably accepted.
      res.status(503).json({
        error: "Unable to accept webhook"
      });
    }
  };
}