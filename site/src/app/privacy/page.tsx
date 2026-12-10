import type { Metadata } from "next";
import { LegalPage } from "@/components/LegalPage";
import { site } from "@/lib/site";

export const metadata: Metadata = { title: "Privacy", description: "What Enclave and its servers never get, what a server holds and for how long." };

// PRIVACY.md in the repository, as a page. Change both together (tests/privacy.test.ts checks
// the date and the section headings against it).
export const UPDATED = "21 October 2026";

export default function PrivacyPage() {
  return (
    <LegalPage
      title="Privacy policy"
      updated={UPDATED}
      intro={
        <p>
          Enclave is a messenger built so that the people who make it and run its servers learn as little about you as possible. This policy covers the Enclave
          apps (Android, iOS, macOS, Windows, Linux) published from github.com/0xnullsect0r/enclave-messenger, and the servers we run. Servers run by other
          operators follow this design too, but each operator is responsible for its own server.
        </p>
      }
    >
      <h2>What we never get</h2>
      <ul>
        <li>
          <strong>Your messages, photos, files, voice notes, calls, locations and stickers.</strong> They are end-to-end encrypted on your device. Servers store
          and pass on only ciphertext they cannot read.
        </li>
        <li>
          <strong>Your contacts and groups.</strong> Your contact list, who is in your groups and who you talk to stay on your devices.
        </li>
        <li>
          <strong>Your phone number or email.</strong> Enclave doesn&apos;t ask for either. Your account is a set of keys made on your device.
        </li>
        <li>
          <strong>Your IP address.</strong> The app reaches servers through Tor onion services (and the Nym mixnet where a server offers it), so a server sees
          traffic from the network, not from you. Every message is the same size, and the app sends cover traffic, so a server can&apos;t tell when you are
          talking.
        </li>
        <li>
          <strong>Analytics, advertising or tracking.</strong> The app has none.
        </li>
      </ul>

      <h2>What a server holds, and for how long</h2>
      <table className="w-full text-[14px]">
        <thead>
          <tr>
            <th>Data</th>
            <th>Why</th>
            <th>How long</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>Your public keys (account and device keys, one-time keys)</td>
            <td>So contacts can start encrypted conversations with you</td>
            <td>Until you delete your account</td>
          </tr>
          <tr>
            <td>Encrypted messages waiting for your other devices or contacts</td>
            <td>Delivery</td>
            <td>Until fetched, at most 30 days</td>
          </tr>
          <tr>
            <td>Encrypted attachments, not linked to your account</td>
            <td>Delivery</td>
            <td>At most 30 days</td>
          </tr>
          <tr>
            <td>Inbox addresses and one-time delivery tokens, which change every week and aren&apos;t linked to who you are</td>
            <td>Delivery</td>
            <td>Until they expire</td>
          </tr>
          <tr>
            <td>Your username, only if you choose one</td>
            <td>So people can find you</td>
            <td>
              Until you delete your account. It is published in a public key-transparency log, as usernames must be to stop a server swapping keys; deleting
              your account leaves only a deletion mark.
            </td>
          </tr>
          <tr>
            <td>A sealed push registration, only if you turn on notifications through Apple or Google</td>
            <td>Waking your phone</td>
            <td>Until you turn it off or delete your account</td>
          </tr>
          <tr>
            <td>A message you report, only if you report it</td>
            <td>Handling abuse</td>
            <td>Until the server&apos;s operator handles it</td>
          </tr>
        </tbody>
      </table>

      <h2>Apple and Google push</h2>
      <p>
        If you allow notifications through Apple (iOS) or Google (Android, Play build, only when you choose it), Apple or Google sees that your device was woken,
        but not by whom or with what. The wake carries no message content. You can use Enclave without them: Android offers UnifiedPush or staying connected.
      </p>

      <h2>Features that reach other services</h2>
      <ul>
        <li>
          <strong>GIF search</strong> (off until you use it) searches Wikimedia Commons through Tor. Wikimedia sees the search, not who you are.
        </li>
        <li>
          <strong>Link previews</strong> (off by default) are fetched by the sender&apos;s device through Tor and sent inside the encrypted message.
        </li>
        <li>
          <strong>Location sharing</strong> reads your location only when you choose to share it, and sends it end-to-end encrypted to that conversation.
        </li>
        <li>
          <strong>Voice transcription</strong> downloads a speech model once, through Tor, and then runs on your device. Your audio never leaves it.
        </li>
      </ul>

      <h2>Permissions</h2>
      <p>
        Camera (scanning codes, photos, video calls), microphone (voice notes and calls), location (only when you share it), notifications, and running in the
        background to receive messages. Each is used only for that purpose, and the camera and microphone only while you are using them.
      </p>

      <h2>Crash reports</h2>
      <p>
        When a part of the app crashes, a report is kept on your device. Nothing is sent unless you choose to send it, and then it goes end-to-end encrypted to
        Enclave Support, with personal data removed.
      </p>

      <h2 id="deleting-your-account">Deleting your account</h2>
      <p>
        In the app: <strong>Settings → Delete my account</strong>, on the device that holds your recovery words. It deletes your public keys, username, inboxes
        and push registration from the server, tells your contacts the account is closed, records the deletion in the key-transparency log, and erases the
        device. Attachments you sent expire on their own within 30 days. <strong>Settings → Erase this device</strong> erases one device only. Uninstalling the
        app removes everything stored on that device. More on the <a href="/delete-account">delete account</a> page.
      </p>

      <h2>Children</h2>
      <p>Enclave is not directed at children under 13 (or the minimum age in your country).</p>

      <h2>Changes</h2>
      <p>
        Changes to this policy are made in <a href={`${site.repo}/blob/main/PRIVACY.md`}>PRIVACY.md</a> in the public repository, where its history is
        visible.
      </p>

      <h2>Contact</h2>
      <p>
        Questions about privacy: open an issue on <a href={site.issues}>GitHub</a>, or use the contact email on the app&apos;s store listing. To report a
        security problem privately, see the <a href={site.security}>security policy</a>.
      </p>
    </LegalPage>
  );
}
