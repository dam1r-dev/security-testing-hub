import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { scanPath } from "../src";

jest.setTimeout(60_000);

function project(files: Record<string, string[]>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "hub-price-"));
  for (const [name, lines] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), lines.join("\n") + "\n");
  }
  return dir;
}

const lines = (dir: string): Array<[string, number]> =>
  scanPath(dir, { config: false })
    .results.flatMap((r) => r.findings.filter((f) => f.ruleId === "price-tampering").map((f): [string, number] => [path.basename(r.file), f.location.startLine]))
    .sort();

describe("price-tampering", () => {
  it("reports amounts from the request in Stripe and PayPal calls, in JS and Python", () => {
    const dir = project({
      "app/api/checkout/route.ts": [
        "import Stripe from 'stripe';",
        "const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);",
        "export async function POST(req: Request) {",
        "  const { amount, name, productId, quantity } = await req.json();",
        "  await stripe.paymentIntents.create({ amount: amount * 100, currency: 'usd' });", // 5
        "  await stripe.checkout.sessions.create({", // 6
        "    mode: 'payment',",
        "    line_items: [{ price_data: { currency: 'usd', product_data: { name }, unit_amount: amount }, quantity: 1 }],",
        "  });",
        "  const product = await db.product.findUnique({ where: { id: productId } });",
        "  await stripe.paymentIntents.create({ amount: product.price * quantity, currency: 'usd' });", // fine: server price
        "  await stripe.checkout.sessions.create({ mode: 'subscription', line_items: [{ price: productId, quantity: 1 }] });", // fine: a Price id
        "  await createOrder({ total: amount });", // the app's own function, not a payment API
        "  return Response.json({});",
        "}",
      ],
      "pay.py": [
        "import stripe",
        "from flask import request",
        "@app.post('/pay')",
        "def pay():",
        "    amount = request.json['amount']",
        "    stripe.PaymentIntent.create(amount=int(amount), currency='usd')", // 6
        "    stripe.checkout.Session.create(mode='payment', line_items=[{'price_data': {'currency': 'usd', 'unit_amount': amount}, 'quantity': 1}])", // 7
        "    stripe.PaymentIntent.create(amount=PRICES['pro'], currency='usd')",
        "    return {}",
      ],
    });
    expect(lines(dir)).toEqual([["pay.py", 6], ["pay.py", 7], ["route.ts", 5], ["route.ts", 6]]);
  });
});
