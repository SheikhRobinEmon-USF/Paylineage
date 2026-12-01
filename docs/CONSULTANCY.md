Advisory only. Nothing in this file is implemented.

## November 30, 2026

**No paid upgrade recommended.**

- **Problem.** An AP analyst needs reliable evidence that a potentially duplicate invoice was paid, cancelled or superseded before deciding whether a replacement can proceed.
- **Free design.** Use local PostgreSQL invoice and execution records, fictional cancellation or correction evidence, independent analyst and steward reviews, and revalidation with the existing Rego/Wasm policy. Incremental service fees are $0.
- **Option if needed later.** Evaluate QuickBooks Online Accounting API `BillPayment` queries for read-only AP history, with a narrowly authorized adapter and no payment operations. Published pricing for standalone read-only API access as of November 30, 2026 is **Not published**. QuickBooks Online subscription prices vary by plan. [BillPayment docs](https://developer.intuit.com/app/developer/qbo/docs/api/accounting/all-entities/billpayment) · [QuickBooks Online pricing](https://quickbooks.intuit.com/pricing/)
- **Trigger.** Revisit after AP users demonstrate that reconciling ledger evidence is a material obstacle to resolving duplicate holds.
- **Data access and lock-in.** The accounting scope can expose supplier, bill and payment metadata. Confirm scope and tenant isolation before connecting, retain only IDs and disposition facts needed for the review, and account for connector outages and changes to provider IDs or query semantics. Use a provider-independent evidence record so past reviews remain verifiable after disconnecting.
