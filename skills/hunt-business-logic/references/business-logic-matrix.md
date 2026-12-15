# Business logic test matrix

A checklist to run against every flow where money, credit, ownership or a limit changes. Each row is one test: what to change, what to observe, and the evidence that turns it into a report. The cited reports for each shape are in `docs/disclosed-reports/hunt-business-logic.md`.

## 1. Map the flow before testing

For each flow (checkout, top-up, transfer, refund, booking, subscription, reward, claim), write down:

| Question | Why it matters |
|---|---|
| Which request creates the order or intent, which one confirms payment, which one fulfils? | Step skipping and validate-then-persist bugs sit between them |
| Which fields carry money: price, quantity, currency, discount, fee, shipping, tax, tip, payee, provider order id? | Each is a tamper target |
| Which state change grants value (credit, points, access, shipping)? | Rewards granted on a non-paid state are a bug class of their own |
| What is idempotent, and what is keyed on what (order id, coupon id, account id)? | Missing uniqueness is the race and reuse surface |
| What does the payment provider send back (redirect parameters, webhook), and is it signed? | Unsigned returns and client-side success flags are forgeable |

## 2. Money fields

| Test | Change | Observe | Evidence |
|---|---|---|---|
| Price tamper | `price`, `unit_price`, `amount` in cart or order body | charged amount vs catalogue price | provider receipt and order record side by side |
| Variant swap | `variant_id` / `sku` / `price_id` after adding to cart | line price after the change | order shows expensive item at cheap price |
| Currency swap | `currency` with the same numeric amount | amount charged in the weaker currency | receipt currency vs order currency |
| Payee swap | merchant, `business`, beneficiary or account id in the provider form | who receives the money; is the invoice marked paid | provider dashboard of your own merchant test account |
| Provider id swap | provider order or transaction id from a cheaper purchase | which order the provider confirmation is reconciled to | two orders, one payment |
| Fee and shipping | negative or zero fee, shipping, tip | order total | total below sum of items |

## 3. Numbers

| Input | Targets |
|---|---|
| `-1`, `-0.01` | quantity, amount, fee, transfer, refund, points |
| `0`, `0.0001` | quantity, amount (does a zero order still fulfil?) |
| `1e9`, `9999999999` | quantity, points, rating, discount percent |
| `2147483647`, `2147483648`, `4294967296` | 32-bit wrap in totals computed as `price * qty` |
| `1.005`, `0.015` | rounding to cents in the attacker's favour |
| Same total split into 100 operations | per-operation rounding, minimum fee bypass |
| `"10"` vs `10`, `[]`, `null`, `true` | type handling in totals (`hunt-parser-differential`) |

## 4. One-time values

| Test | How | Evidence |
|---|---|---|
| Coupon reuse | same code on a second order, a second account, after cancelling the first order | two orders with the discount |
| Coupon stacking | two codes, or one code twice in an array | total below the best single discount |
| Code enumeration | sequential or short codes without rate limiting | count of valid codes found in a bounded test, not their use |
| Reward on unpaid state | cash on delivery, pending bank transfer, cancelled order | points or credit balance after cancellation |
| Referral self-loop | refer a second account you own | credit on both, with limits noted |
| Refund larger than payment | partial refunds whose sum exceeds the charge; refund after a price change | refund total vs charge |

Run parallel versions of each with `hunt-race-condition` once the sequential test is understood.

## 5. Ledgers

| Test | How |
|---|---|
| Duplicate items | the same id twice in any list that is totalled (proofs, line items, transfer legs) |
| Self-transfer | source and destination the same account |
| Reverse transfer | swap source and destination fields in a transfer you own |
| Check-then-debit | balance check and debit in separate requests or transactions |
| Unsigned return | payment success read from a redirect parameter or response body instead of a signed webhook |

## 6. Ownership and claims

| Test | How |
|---|---|
| Claim with your own proof | claim flows that send the OTP or email to a value you control |
| Namespace squatting | create the name, package, handle or domain mapping before the owner does |
| Claim after removal | removed owners and members regaining the object through a side endpoint (`hunt-workflow-bypass`) |

## 7. Abuse of automation

| Test | How |
|---|---|
| Threshold actions | report, flag, vote, rate from several of your own accounts against your own content |
| Unlimited actions | review, rating, invite, message endpoints without per-actor limits |

Keep every test on your own accounts and content. Report the mechanism and a bounded demonstration, not the maximum you could extract.

## 8. What makes it a report

1. The business rule, in one sentence, as the program states it (pricing page, terms, UI limit).
2. The request that breaks it, minimal and replayable.
3. The provider or ledger record showing the effect, from your own test account.
4. The amount at stake, estimated per transaction and per day, without exploiting at scale.
5. Refund or cancel what you bought, and say so in the report.
