export class KycRateLimitError extends Error {
  constructor(
    public readonly maxRetries: number,
    public readonly lastStatusCode: number
  ) {
    super(
      `KYC API rate limit exceeded after ${maxRetries} retries`
    );

    this.name = "KycRateLimitError";
  }
}