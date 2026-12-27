import express from "express";
import { Pool } from "pg";

import {
  OAuthTokenProvider,
  KycTokenManager
} from "./tokenManagerKYCService";

import { KycRetryService } from "./kycRetryService";
import { KycApiClient } from "./kycApiClient";

import {
  PostgresKycWebhookRepository
} from "./kycWebhookRepository";

import { KycWebhookController } from "./kycWebhookController";
import { KycWebhookWorker } from "./kycWebhookWorker";

const app = express();
const db = new Pool({
  connectionString: process.env.DATABASE_URL
});

app.use(express.json());

const tokenProvider = new OAuthTokenProvider(
  process.env.KYC_TOKEN_URL!,
  process.env.KYC_CLIENT_ID!,
  process.env.KYC_CLIENT_SECRET!
);

const tokenManager = new KycTokenManager(tokenProvider);

const retryService = new KycRetryService();

const kycClient = new KycApiClient(
  tokenManager,
  retryService,
  process.env.KYC_API_URL!
);

const webhookRepository =
  new PostgresKycWebhookRepository(db);

const webhookController =
  new KycWebhookController(webhookRepository);

const webhookWorker = new KycWebhookWorker(db);

app.post(
  "/webhooks/kyc",
  webhookController.handle
);

app.get("/health", (_req, res) => {
  res.status(200).json({ status: "healthy" });
});

app.listen(3000, () => {
  console.log("SSS KYC service running on port 3000");
});

// Example background worker loop.
async function startWebhookWorker(): Promise<void> {
  while (true) {
    try {
      const processed = await webhookWorker.processNextEvent();

      if (!processed) {
        await new Promise(resolve => setTimeout(resolve, 1000));
      }
    } catch (error) {
      console.error("Webhook worker failure", error);

      await new Promise(resolve => setTimeout(resolve, 2000));
    }
  }
}

void startWebhookWorker();