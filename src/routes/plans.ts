import { Hono } from "hono";
import { getPublicPlans } from "../lib/plans.js";

const plans = new Hono();

plans.get("/", (c) => c.json({ plans: getPublicPlans() }));

export default plans;
