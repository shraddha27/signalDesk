import { NextFunction, Request, Response } from "express";
import "./auth.types";

interface RedisClient {
  get(key: string): Promise<string | null>;
  set(key: string, value: string, "EX", ttl: number): Promise<unknown>;
  del(key: string): Promise<unknown>;
}

interface InvestorRepository {
  findById(id: string): Promise<{
    tenant_id: string;
    status: string;
  } | null>;
}

interface TenantRepository {
  findById(id: string): Promise<{ status: string } | null>;
}

interface AuthorizationContext {
  investorStatus: string;
  investorTenantId: string | null;
  tenantStatus: string;
}

function cacheKey(tenantId: string, investorId: string): string {
  return `authorization:${tenantId}:${investorId}`;
}

function denyCrossTenant(
  req: Request,
  res: Response,
  claims: { tenant_id: string; investor_id: string },
  actualTenantId: string
): void {
  console.warn("cross_tenant_access", {
    event: "cross_tenant_access",
    investor_id: claims.investor_id,
    claimed_tenant_id: claims.tenant_id,
    actual_tenant_id: actualTenantId,
    method: req.method,
    path: req.path,
    request_id: req.headers["x-request-id"]
  });

  res.status(404).json({
    success: false,
    error: {
      code: "RESOURCE_NOT_FOUND",
      message: "Property not found"
    }
  });
}

export function tenantIsolation(
  redis: RedisClient,
  investorRepository: InvestorRepository,
  tenantRepository: TenantRepository
) {
  return async (
    req: Request,
    res: Response,
    next: NextFunction
  ): Promise<void> => {
    const claims = req.auth;

    if (!claims?.tenant_id || !claims?.investor_id) {
      res.status(401).json({
        success: false,
        error: { code: "INVALID_TENANT_CONTEXT" }
      });
      return;
    }

    const key = cacheKey(claims.tenant_id, claims.investor_id);

    try {
      let cachedContext: AuthorizationContext | null = null;

      try {
        const cached = await redis.get(key);

        if (cached) {
          cachedContext = JSON.parse(cached) as AuthorizationContext;
        }
      } catch (error) {
        console.error("Redis authorization cache read failed", error);
      }

      if (
        cachedContext?.investorStatus === "ACTIVE" &&
        cachedContext.investorTenantId === claims.tenant_id &&
        cachedContext.tenantStatus === "ACTIVE"
      ) {
        next();
        return;
      }

      if (
        cachedContext?.investorTenantId &&
        cachedContext.investorTenantId !== claims.tenant_id
      ) {
        denyCrossTenant(
          req,
          res,
          claims,
          cachedContext.investorTenantId
        );
        return;
      }

      if (
        cachedContext &&
        (
          cachedContext.investorStatus !== "ACTIVE" ||
          cachedContext.tenantStatus !== "ACTIVE"
        )
      ) {
        res.status(403).json({
          success: false,
          error: {
            code: cachedContext.investorStatus !== "ACTIVE"
              ? "INVALID_INVESTOR_CONTEXT"
              : "INVALID_TENANT"
          }
        });
        return;
      }

      const [investor, tenant] = await Promise.all([
        investorRepository.findById(claims.investor_id),
        tenantRepository.findById(claims.tenant_id)
      ]);

      const context: AuthorizationContext = {
        investorStatus:
          investor?.tenant_id === claims.tenant_id
            ? investor.status
            : "NOT_FOUND",
        investorTenantId: investor?.tenant_id ?? null,
        tenantStatus: tenant?.status ?? "NOT_FOUND"
      };

      try {
        await redis.set(key, JSON.stringify(context), "EX", 300);
      } catch (error) {
        console.error("Redis authorization cache write failed", error);
      }

      if (
        context.investorStatus !== "ACTIVE" ||
        context.tenantStatus !== "ACTIVE"
      ) {
        if (
          context.investorTenantId &&
          context.investorTenantId !== claims.tenant_id
        ) {
          denyCrossTenant(
            req,
            res,
            claims,
            context.investorTenantId
          );
          return;
        }

        res.status(403).json({
          success: false,
          error: {
            code: context.investorStatus !== "ACTIVE"
              ? "INVALID_INVESTOR_CONTEXT"
              : "INVALID_TENANT"
          }
        });
        return;
      }

      next();
    } catch (error) {
      next(error);
    }
  };
}

export async function invalidateAuthorization(
  redis: RedisClient,
  tenantId: string,
  investorId: string
): Promise<void> {
  await redis.del(cacheKey(tenantId, investorId));
}
