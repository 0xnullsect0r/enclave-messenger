# App review notes (App Store Connect, Google Play)

Enclave has no sign-in: an account is keys made on a device. Reviewers get a
demo account through the App Review page (`crates/enclave-review`,
`docs/19-ops.md` §6), which links their device to it, with a contact, Sam,
who answers.

- Page: <https://review.enclave.aricummings.com>
- Password: Proton Pass, vault Personal, item **"Enclave App Review page"**
  (paste it into the forms below; it is not kept in this repository).
- The page links at most 5 devices to the demo account; a sixth link removes
  the oldest, and each is removed after 14 days. A reviewer can link again
  whenever they need to.

## App Store Connect → App Review Information

**Sign-in required:** Yes. User name: `app-review` · Password: (from Proton Pass)

**Notes** (paste as is):

> Enclave has no user names or passwords: an account is created on the device
> and its keys never leave it. To review with a ready account and a contact
> who answers, link this device to our demo account:
>
> 1. Open Enclave. On the first screen choose "I already have Enclave".
> 2. Tap "Copy code". (It may take up to a minute to show while the app
>    connects privately through Tor.)
> 3. In Safari open https://review.enclave.aricummings.com, enter the password
>    given in the Sign-In Information above, paste the code and tap
>    "Link this device".
> 4. Return to Enclave: it opens the demo account. "Sam" is in your
>    conversations and answers every message you send.
>
> You can also choose "Get started" to create a new account of your own; you
> would then have no contacts until you invite someone.
>
> Network: Enclave connects only through Tor (built in). On networks that
> block Tor, the app offers built-in bridges on its screen.
>
> Encryption: Enclave uses end-to-end encryption (the app's export compliance
> answers are on file).

## Google Play Console → App content → App access

**All or some functionality is restricted:** Add instructions:

- Name: `Demo account (App Review page)`
- Username: `app-review`
- Password: (from Proton Pass)
- Any other information needed to access your app (paste as is; Play allows 500 characters):

> No user names: an account is keys made on the device. For a demo account
> with a contact who answers: open Enclave, choose "I already have Enclave",
> tap "Copy code" (up to a minute while it connects via Tor), open
> https://review.enclave.aricummings.com in a browser, enter the password
> above, paste the code, tap "Link this device". Enclave opens the demo
> account; "Sam" answers every message. "Get started" makes a fresh account.
> If the network blocks Tor, the app offers bridges.

Entered in Play Console on 2026-12-11 ("full access" ticked).
