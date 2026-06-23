import { Principal } from "../core/types.js";

export interface PrincipalResolver {
  resolve(token: string | undefined): Principal | null;
}
