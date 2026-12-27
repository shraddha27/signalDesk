import axios from "axios";
import { KycTokenManager } from "./tokenManagerKYCService";
import { KycRetryService } from "./kycRetryService";

export interface KycInvestorResponse {
  investor_id: string;
  status: "approved" | "rejected" | "pending";
}

export class KycApiClient {

  constructor(
    private readonly tokenManager: KycTokenManager,
    private readonly retryService: KycRetryService,
    private readonly baseUrl: string
  ) {}

  async getInvestorStatus(
    investorId: string
  ): Promise<KycInvestorResponse> {

    return this.retryService.execute(async () => {

      const token = await this.tokenManager.getToken();

      const response = await axios.get<KycInvestorResponse>(
        `${this.baseUrl}/investors/${encodeURIComponent(investorId)}/status`,
        {
          headers: {
            Authorization: `Bearer ${token}`
          },
          timeout: 10000
        }
      );

      return response.data;
    });
  }
}