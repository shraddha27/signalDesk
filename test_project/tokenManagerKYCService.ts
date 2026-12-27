//fetches token on first use
//cache the token in memory
//refresh five mins before expiry
//handle simeoultaneous requests without making multiple token requests
//if refreshing fails continue using existing token ntiil it expires
//if existing token is expired fail safely

import axios from "axios";

export interface OAuthTokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
}

export interface TokenProvider {
  fetchToken(): Promise<OAuthTokenResponse>;
}

export interface AccessToken {
  value: string;
  expiresAt: number;
}

export class TokenUnavailableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TokenUnavailableError";
  }
}

export class OAuthTokenProvider implements TokenProvider {
  constructor(
    private readonly tokenUrl: string,
    private readonly clientId: string,
    private readonly clientSecret: string
  ) {}

  async fetchToken(): Promise<OAuthTokenResponse> {
    const response = await axios.post<OAuthTokenResponse>(
      this.tokenUrl,
      new URLSearchParams({
        grant_type: "client_credentials",
        client_id: this.clientId,
        client_secret: this.clientSecret
      }),
      {
        headers: {
          "Content-Type": "application/x-www-form-urlencoded"
        },
        timeout: 10000
      }
    );

    return response.data;
  }
}

export class KycTokenManager {
  private cachedToken?: AccessToken;
  private refreshPromise?: Promise<AccessToken>;

  private readonly refreshBufferMs = 5 * 60 * 1000;

  constructor(
    private readonly provider: TokenProvider
  ) {}

  async getToken(): Promise<string> {
    const now = Date.now();

    if (
      this.cachedToken &&
      now < this.cachedToken.expiresAt - this.refreshBufferMs
    ) {
      return this.cachedToken.value;
    }

    // Prevent multiple simultaneous token refresh requests.
    if (!this.refreshPromise) {
      this.refreshPromise = this.refreshToken();
    }

    try {
      const token = await this.refreshPromise;
      return token.value;
    } catch (error) {
      // Keep using the previous token only if it is still valid.
      if (
        this.cachedToken &&
        Date.now() < this.cachedToken.expiresAt
      ) {
        console.error(
          "Token refresh failed. Using existing valid token."
        );

        return this.cachedToken.value;
      }

      throw new TokenUnavailableError(
        "Unable to obtain a valid KYC access token."
      );
    } finally {
      this.refreshPromise = undefined;
    }
  }

  private async refreshToken(): Promise<AccessToken> {
    const response = await this.provider.fetchToken();

    if (
      !response.access_token ||
      !Number.isFinite(response.expires_in) ||
      response.expires_in <= 0
    ) {
      throw new Error("Invalid OAuth token response");
    }

    const token: AccessToken = {
      value: response.access_token,
      expiresAt: Date.now() + response.expires_in * 1000
    };

    this.cachedToken = token;

    return token;
  }

  invalidateToken(): void {
    this.cachedToken = undefined;
  }
}