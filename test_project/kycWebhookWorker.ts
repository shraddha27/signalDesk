

import { Pool } from "pg";

export class KycWebhookWorker {
  constructor(private readonly db: Pool) {}

  async processNextEvent(): Promise<boolean> {
    const client = await this.db.connect();

    try {
      await client.query("BEGIN");

      //UPDATE SKIP LOCKED to allow multiple workers to process different events safely

      const result = await client.query(
        `SELECT *
         FROM kyc_webhook_inbox
         WHERE processing_status = 'pending'
         ORDER BY received_at
         FOR UPDATE SKIP LOCKED
         LIMIT 1`
      );

      if (result.rows.length === 0) {
        await client.query("COMMIT");
        return false;
      }

      const event = result.rows[0];

      // Avoid overwriting a newer KYC status with an older event.
      await client.query(
        `UPDATE investors
         SET kyc_status = $1,
             kyc_updated_at = $2
         WHERE investor_id = $3
           AND (
             kyc_updated_at IS NULL
             OR kyc_updated_at <= $2
           )`,
        [
          event.new_status,
          event.event_timestamp,
          event.investor_id
        ]
      );

      await client.query(
        `UPDATE kyc_webhook_inbox
         SET processing_status = 'processed',
             processed_at = NOW(),
             attempts = attempts + 1
         WHERE event_id = $1`,
        [event.event_id]
      );

      await client.query("COMMIT");

      return true;

    } catch (error) {
      await client.query("ROLLBACK");
      throw error;

    } finally {
      client.release();
    }
  }
}