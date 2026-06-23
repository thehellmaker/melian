import { Principal } from "../core/types.js";
import { PrincipalResolver } from "./principal.js";

export class BearerTokenResolver implements PrincipalResolver {
  constructor(private readonly principals: Map<string, Principal>) {}

  resolve(token: string | undefined): Principal | null {
    if (!token) return null;
    return this.principals.get(token) ?? null;
  }
}
