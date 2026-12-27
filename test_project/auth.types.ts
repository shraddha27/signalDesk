export interface AuthClaims {
  tenant_id: string;
  investor_id: string;
}

declare global {
  namespace Express {
    interface Request {
      auth?: AuthClaims;
    }
  }
}