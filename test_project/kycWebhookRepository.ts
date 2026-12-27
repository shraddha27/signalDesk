import { Pool } from "pg";

export class PostgresKycWebhookRepository
  implements KycWebhookRepository {

  constructor(private readonly db: Pool) {}

  async saveEvent(
    event: KycWebhookPayload
  ): Promise<boolean> {

    const result = await this.db.query(
      `INSERT INTO kyc_webhook_inbox
       (event_id, investor_id, new_status, event_timestamp)
       VALUES ($1, $2, $3, $4)
       ON CONFLICT (event_id) DO NOTHING
       RETURNING event_id`,
      [
        event.event_id,
        event.investor_id,
        event.new_status,
        event.timestamp
      ]
    );

    return result.rowCount === 1;
  }
}