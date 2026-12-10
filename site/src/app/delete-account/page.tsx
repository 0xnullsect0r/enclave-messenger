import type { Metadata } from "next";
import { LegalPage } from "@/components/LegalPage";
import { site } from "@/lib/site";

export const metadata: Metadata = { title: "Delete your account", description: "How to delete your Enclave account, and what is deleted." };

/** /delete-account: Google Play's "Delete account URL". */
export default function DeleteAccountPage() {
  return (
    <LegalPage
      title="Delete your Enclave account"
      intro={
        <p>
          Your Enclave account lives on your devices, not on a website, so it is deleted from the app. There is no email or password to send us, and we
          couldn&apos;t find your account from one anyway.
        </p>
      }
    >
      <h2>In the app</h2>
      <ol>
        <li>Open Enclave on the device that holds your recovery words (the one you made the account on, or one you restored them to).</li>
        <li>
          Go to <strong>Settings → Delete my account</strong> and confirm.
        </li>
      </ol>

      <h2>What is deleted</h2>
      <ul>
        <li>On the server: your public keys, your username if you had one, your inboxes, messages waiting for you, and your push registration.</li>
        <li>Your contacts are told the account is closed.</li>
        <li>The device is erased: messages, contacts, media and keys.</li>
      </ul>

      <h2>What stays, and for how long</h2>
      <ul>
        <li>
          A deletion mark in the public key-transparency log, where your username (if you had one) was published. The log can&apos;t forget entries; that is
          what stops a server from swapping anyone&apos;s keys.
        </li>
        <li>Encrypted attachments you sent, which nobody but their recipients can open, expire on their own within 30 days.</li>
        <li>Copies your contacts kept of your messages stay on their devices.</li>
      </ul>

      <h2 id="data">Deleting only some data</h2>
      <ul>
        <li>
          <strong>One device:</strong> Settings → Erase this device. The account and your other devices keep working.
        </li>
        <li>
          <strong>Messages:</strong> delete a conversation, or set disappearing messages on it.
        </li>
        <li>
          <strong>Everything on a phone:</strong> uninstalling the app removes all it stored there.
        </li>
      </ul>

      <h2>Lost your device?</h2>
      <p>
        Without a device and without your recovery words, nobody can delete the account, you included: that is the price of having no email or phone number
        behind it. Messages waiting for it and attachments still expire within 30 days. Questions: open an issue on{" "}
        <a href={site.issues}>GitHub</a>, or see the <a href="/privacy">privacy policy</a>.
      </p>
    </LegalPage>
  );
}
