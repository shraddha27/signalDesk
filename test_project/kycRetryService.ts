import axios, { AxiosError } from "axios";
import { KycRateLimitError } from "./kycErrors";

export interface RetryOptions {
  maxRetries: number;
  initialDelayMs: number;
  maxDelayMs: number;
}

export interface RetryExecutor {
  execute<T>(
    operation: () => Promise<T>
  ): Promise<T>;
}

export class KycRetryService implements RetryExecutor {

  constructor(
    private readonly options: RetryOptions = {
      maxRetries: 5,
      initialDelayMs: 1000,
      maxDelayMs: 30000
    }
  ) {}

  async execute<T>(
    operation: () => Promise<T>
  ): Promise<T> {

    let delay = this.options.initialDelayMs;

    for (
      let attempt = 0;
      attempt <= this.options.maxRetries;
      attempt++
    ) {

      try {
        return await operation();

      } catch (error) {

        if (
          !axios.isAxiosError(error) ||
          error.response?.status !== 429
        ) {
          throw error;
        }

        if (attempt === this.options.maxRetries) {
          throw new KycRateLimitError(
            this.options.maxRetries,
            429
          );
        }

        const retryAfter = this.getRetryAfter(
          error as AxiosError
        );

        const jitter = Math.random() * delay * 0.2;

        const waitTime = Math.min(
          Math.max(delay, retryAfter ?? 0) + jitter,
          this.options.maxDelayMs
        );

        console.warn(
          `KYC rate limited. Retry ${attempt + 1} ` +
          `in ${waitTime}ms`
        );

        await this.sleep(waitTime);

        delay = Math.min(
          delay * 2,
          this.options.maxDelayMs
        );
      }
    }

    throw new Error("Unexpected retry execution state");
  }

  private getRetryAfter(
    error: AxiosError
  ): number | null {

    const header = error.response?.headers["retry-after"];

    if (header === undefined) {
      return null;
    }

    const value = Array.isArray(header)
      ? header[0]
      : String(header);

    const seconds = Number(value);

    if (Number.isFinite(seconds) && seconds >= 0) {
      return seconds * 1000;
    }

    // Retry-After can also contain an HTTP date.
    const date = Date.parse(value);

    return Number.isNaN(date)
      ? null
      : Math.max(0, date - Date.now());
  }

  private sleep(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms));
  }
}