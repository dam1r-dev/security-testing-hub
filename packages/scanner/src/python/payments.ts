import { SyntaxNode, findNodes } from "../parsers/utils";
import { callArguments, calleeText } from "./engine";
import { SinkSpec } from "./sinks";

// stripe.PaymentIntent.create(amount=...), stripe.checkout.Session.create(line_items=[{"price_data": {"unit_amount": ...}}]),
// stripe.Charge.create, stripe.InvoiceItem.create, stripe.PaymentLink.create; the StripeClient style (client.payment_intents.create).
const PAYMENT_CALL = /(?:^|\.)(?:PaymentIntent|Charge|InvoiceItem|PaymentLink|checkout\.Session|payment_intents|charges|invoice_items|payment_links|checkout\.sessions)\.create$/;
const AMOUNT_KEY = /^(?:amount|unit_amount|unit_amount_decimal|total|value)$/;

function keyText(node: SyntaxNode | null): string {
  return (node?.text ?? "").replace(/^[rbuRBU]*["']|["']$/g, "");
}

// `int(amount)` is still the buyer's number: a cast cleans a value for SQL, not for a price.
const CAST = /^(?:int|float|round|Decimal|decimal\.Decimal|abs)$/;

function unwrapCast(value: SyntaxNode): SyntaxNode {
  let node = value;
  for (let i = 0; i < 4 && node.type === "call" && CAST.test(calleeText(node)); i++) node = callArguments(node).positional[0] ?? node;
  return node;
}

/** The amount arguments of a payment call: `amount=` and the amount keys of the dictionaries passed to it. */
function amountArgs(call: SyntaxNode): SyntaxNode[] {
  const { keywords } = callArguments(call);
  const found: SyntaxNode[] = [];
  for (const [key, value] of keywords) {
    if (AMOUNT_KEY.test(key)) found.push(value);
    for (const pair of findNodes(value, (n) => n.type === "pair")) {
      const value2 = pair.childForFieldName("value");
      if (value2 && AMOUNT_KEY.test(keyText(pair.childForFieldName("key"))) && value2.type !== "dictionary") found.push(value2);
    }
  }
  // `product.price * quantity`: a server price times the buyer's quantity
  return found.map(unwrapCast).filter((v) => !(v.type === "binary_operator" && v.childForFieldName("operator")?.text === "*" && [v.childForFieldName("left"), v.childForFieldName("right")].every((s) => s && s.type !== "integer" && s.type !== "float")));
}

export function paymentSinks(call: SyntaxNode): SinkSpec[] {
  if (!PAYMENT_CALL.test(calleeText(call))) return [];
  const args = amountArgs(call);
  if (args.length === 0) return [];
  return [
    {
      rule: "price-tampering",
      severity: "high",
      confidence: "medium",
      args,
      message: (via) =>
        `The amount charged comes from the request ('${via}'): the buyer can change it and pay one cent for anything. ` +
        "Take only the product id and quantity from the request, look the price up on the server (your database or a Stripe Price id), and check the quantity is a positive whole number.",
    },
  ];
}
