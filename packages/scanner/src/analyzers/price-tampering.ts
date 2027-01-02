import { SyntaxNode } from "../parsers/utils";
import { AnalyzerConfig, BaseAnalyzer } from "./base-analyzer";
import { isRequestSource } from "./sources";

/*
 * The browser decides what the customer pays: `stripe.paymentIntents.create({ amount: req.body.amount })`,
 * `price_data: { unit_amount: body.price }`. The buyer edits the request and pays one cent. The server must look the
 * price up itself (from the product id, in its own database or Stripe Price objects) and only take the quantity and
 * the product id from the request.
 */

// Stripe (checkout sessions, payment intents, charges, invoice items, payment links), PayPal orders, Razorpay, Mollie.
const PAYMENT_CALL =
  /(?:^|\.)(?:checkout\.sessions|paymentIntents|charges|invoiceItems|paymentLinks)\.create$|(?:^|\.)orders\.(?:create|orders\.create)$|(?:^|\.)payments\.create$/;
const PAYMENT_RECEIVER = /stripe|paypal|razorpay|mollie|payments?|checkout|billing/i;
// `price: priceId` is a Stripe Price object chosen by id: its amount is fixed in Stripe, so it is not listed here.
const AMOUNT_KEY = /^(?:amount|unit_amount|unit_amount_decimal|unitAmount|total|value)$/;

function pairs(node: SyntaxNode): Array<{ key: string; value: SyntaxNode }> {
  const found: Array<{ key: string; value: SyntaxNode }> = [];
  const visit = (n: SyntaxNode, depth: number): void => {
    if (depth > 16) return;
    if (n.type === "pair") {
      const key = n.childForFieldName("key")?.text.replace(/^["'`]|["'`]$/g, "") ?? "";
      const value = n.childForFieldName("value");
      if (value) {
        found.push({ key, value });
        visit(value, depth + 1);
      }
      return;
    }
    if (n.type === "shorthand_property_identifier") found.push({ key: n.text, value: n });
    for (const child of n.namedChildren) visit(child, depth + 1);
  };
  visit(node, 0);
  return found;
}

function isPaymentCall(node: SyntaxNode): boolean {
  if (node.type !== "call_expression") return false;
  const callee = node.childForFieldName("function")?.text.replace(/\s+/g, "") ?? "";
  if (!PAYMENT_CALL.test(callee)) return false;
  // `orders.create` / `payments.create` are common names: only on a payment client
  if (/orders\.|payments\./.test(callee) && !PAYMENT_RECEIVER.test(callee.split(".")[0] ?? "")) return false;
  return true;
}

/**
 * `product.price * body.quantity`: a price the server holds times the quantity the buyer chose. Both sides are names, so
 * one is taken to be the server's price. (`body.amount * 100`, dollars to cents, keeps a number on one side and is reported.)
 */
function isPriceTimesQuantity(value: SyntaxNode): boolean {
  let node = value;
  while (node.type === "parenthesized_expression" || (node.type === "call_expression" && /^(?:Math\.round|Math\.floor|Math\.ceil|Number|parseInt|parseFloat)$/.test(node.childForFieldName("function")?.text ?? ""))) {
    node = (node.type === "call_expression" ? node.childForFieldName("arguments")?.namedChild(0) : node.namedChild(0)) ?? node;
    if (node === value) break;
  }
  if (node.type !== "binary_expression" || node.childForFieldName("operator")?.text !== "*") return false;
  const sides = [node.childForFieldName("left"), node.childForFieldName("right")];
  return sides.every((side) => side && side.type !== "number");
}

// `Number(body.amount)` is still the buyer's number: a cast cleans a value for SQL, not for a price.
const CAST = /^(?:Number|parseInt|parseFloat|Math\.round|Math\.floor|Math\.ceil|Math\.trunc|BigInt)$/;

function unwrapCast(value: SyntaxNode): SyntaxNode {
  let node = value;
  for (let i = 0; i < 4 && node.type === "call_expression" && CAST.test(node.childForFieldName("function")?.text ?? ""); i++) {
    node = node.childForFieldName("arguments")?.namedChild(0) ?? node;
  }
  return node;
}

/** The amount fields of the call: `amount`, `unit_amount` inside `price_data`, PayPal's `amount.value`. */
export function amountArguments(call: SyntaxNode): SyntaxNode[] {
  const args = call.childForFieldName("arguments");
  if (!args) return [];
  return pairs(args)
    .filter(({ key, value }) => AMOUNT_KEY.test(key) && value.type !== "object" && !isPriceTimesQuantity(value))
    .map(({ value }) => unwrapCast(value));
}

export class PriceTamperingAnalyzer extends BaseAnalyzer {
  protected config(): AnalyzerConfig {
    return {
      ruleId: "price-tampering",
      severity: "high",
      confidence: "medium",
      isSource: isRequestSource,
      isSink: isPaymentCall,
      sinkArgs: amountArguments,
      messageFor: (via) =>
        `The amount charged comes from the request ('${via}'): the buyer can change it in the browser's dev tools and pay one cent for anything. ` +
        "Take only the product id and quantity from the request, look the price up on the server (your database or a Stripe Price id: line_items: [{ price: 'price_...', quantity }]), and check the quantity is a positive whole number.",
    };
  }
}
