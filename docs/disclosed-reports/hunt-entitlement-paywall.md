# hunt-entitlement-paywall — Pattern Library

> Patterns and verifiable public examples behind `hunt-entitlement-paywall`, distilled from 164 HackerOne reports whose titles name subscriptions, premium or paid features, plan limits, quotas, seats or trials, and from Pentester Land write-ups tagged payment bypass or logic flaw. Targets are genericized. More with `cbh kb search "premium feature bypass" --kind report`.

An entitlement bug is a **business logic bug about what an account has paid for**. The application knows the plan, and the UI hides what the plan does not include, but the API that performs the action does not ask. Every SaaS with a pricing page has this surface: plan-gated features, numeric limits (members, projects, folders, storage, API calls), trials, and premium content.

## Cited Public Examples

### Plan-gated feature reachable through the API
- **Source:** project visibility reserved for higher subscription tiers set by editing the request body (<https://hackerone.com/reports/3370430>); a free plan generating an invitation link with a role restricted to the paid plan (<https://hackerone.com/reports/3591764>); a custom background reserved for subscribers saved through the build-save request (<https://hackerone.com/reports/989415>); subscriber-only avatars applied without a subscription (<https://hackerone.com/reports/1029027>); a non-premium user changing cashback retailers beyond the free allowance in a mobile API (<https://hackerone.com/reports/672487>); a premium short email address claimed through a bypass of the signup check (<https://hackerone.com/reports/963774>); a member not allowed to use a chatbot integration reaching it by editing the mention and configuration ids (<https://hackerone.com/reports/3112106>).
- **Pattern shape:** The UI greys out the option; the endpoint behind it accepts the value from any plan.
- **Key trick:** On a paid test account, record every request a premium feature sends; replay each one from a free account with the free account's session.

### Numeric limits enforced at the wrong moment
- **Source:** a three-user workspace limit bypassed by sending invitations ahead of time and letting them be accepted after the limit was reached (<https://hackerone.com/reports/3102890>); a ten-folder limit bypassed by parallel creation requests (<https://hackerone.com/reports/3104355>); invitation quotas bypassed by a race (<https://hackerone.com/reports/1460373>); per-order quantity limits enforced only in the UI before adding to the cart (<https://hackerone.com/reports/246803>, $250).
- **Pattern shape:** The limit is checked when something is **created**, not when it **takes effect** (invite sent vs accepted), or the count and the insert are not atomic.
- **Key trick:** For each limit, find the second path to the same end state (pending invites, import, API, duplication, restore from trash) and the parallel version of the first path.

### Trials and promotional premium
- **Source:** a "free premium days" retention offer claimed many times through a race (<https://hackerone.com/reports/1037430>); several free trials stacked on one account through a race, raising language and string limits (<https://hackerone.com/reports/1087188>); a trial subscription started on a victim's account through CSRF (<https://hackerone.com/reports/334139>); a paid membership obtained for free through the gift feature before a card was on file (<https://hackerone.com/reports/951230>).
- **Pattern shape:** Trial and gift paths create entitlements without the checks of the purchase path.

### Paid content and goods served without the check
- **Source:** premium channels and videos reachable through an unauthenticated API (<https://hackerone.com/reports/2979176>); tickets booked at no cost by bypassing the card step of a checkout (<https://hackerone.com/reports/422331>); a reward-redemption form issuing third-party licences without checking eligibility, allowing unlimited redemptions (<https://hackerone.com/reports/3378540>).
- **Pattern shape:** Content or licence delivery is a separate service that trusts that the caller already checked.

### Plan changes and review gates
- **Source:** upgrading and downgrading a plan right after a profile change skipped the review that should have followed it (<https://hackerone.com/reports/2257374>, $250); a least-privileged user cancelling the owner's subscription through the API (<https://hackerone.com/reports/1084865>); an unauthenticated endpoint editing a payment's billing information (<https://hackerone.com/reports/3869124>).
- **Pattern shape:** Plan transitions run side effects (review, cleanup, re-verification) that a quick upgrade/downgrade sequence skips, and billing actions sit outside the role model (`hunt-access-control-matrix`).

### Write-ups (Pentester Land, cited by URL)
- Annual subscription bought for one penny: <https://craighays.com/how-i-bought-a-240-pound-annual-subscription-for-bargain-1-penny/>
- Paid subscription obtained for free ($500): <https://blog.securitybreached.org/2018/05/18/get-subscription-of-120-year-for-free-bug-bounty-poc>
- Subscription plans obtained for free through an OTP bypass: <https://blog.securitybreached.org/2022/02/27/hacking-subscription-plans-for-free-service/>
- Premium tier through mass assignment: <https://iamnoob.medium.com/bugbounty-how-do-i-get-a-premium-tier-account-without-paying-a-penny-767921a6c4e4>
- Free plan shown as paid through response manipulation: <https://ibraradi.gitbook.io/write-up/upgrade-plan-from-free-to-paid-via-response-manipulation>
- Premium feature unlocked for a normal user through response manipulation ($500): <https://medium.com/@zikola1/response-manipulation-lead-to-premium-feature-by-normal-user-reward-of-500-43381f769ab1>
- Payment skipped when a subscription ends: <https://aidilarf.medium.com/how-do-i-bypass-payment-when-a-subscription-ends-so-i-dont-have-to-pay-for-my-subscription-3889ab3f7484>
- Weekly limits of a free account bypassed: <https://ashok314.medium.com/bug-report-bypassing-weekly-limits-in-basic-free-linkedin-account-f5265ac0418a>
- Trial users reaching a premium feature through a race: <https://blog.agilehunt.com/blogs/security/race-condition-vulnerability-in-azure-video-indexer-allowed-trial-account-users-use-advance-premium-feature>
- "Unlimited" credit on new accounts of an AI platform: <https://checkmarx.com/blog/openai-allowed-unlimited-credit-on-new-accounts/>
- Trial licence request limit bypassed: <https://cho0k.com/wp-content/uploads/2021/08/FullPoC.pdf>
- Premium content unlocked by DOM manipulation (client-only gate): <https://opsecx.com/index.php/2018/09/07/bypassing-hotstar-premium-with-dom-manipulation-and-some-javascript/>
- Paid apps downloaded for free from an app store: <https://evowizz.dev/blog/huawei-appgallery-vulnerability>
- Plan change logic in a broadband provider: <https://s1gnalcha0s.github.io/logic/2020/02/17/Google-Fiber.html>

## Grading notes

- **Response manipulation alone is not a bug.** Changing `"plan":"free"` to `"pro"` in a response only changes what your browser shows. It is a finding when the next request — the one that performs the premium action — succeeds on the server.
- **Client-only gates** (premium content hidden with CSS or JavaScript, data already in the page) are real when the data itself is the paid product.
- Programs rate these by revenue impact. State the price of the plan and what the free account obtained.
