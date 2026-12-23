import { Link } from 'react-router';

export function meta() {
  return [
    { title: 'What the server can see' },
    {
      name: 'description',
      content: 'What is encrypted, what the server can see, and what the app does not protect',
    },
  ];
}

// Keep this page in step with docs/architecture/privacy-summary.md and the
// protocol. It must never describe stronger protection than the app provides.

const encrypted = [
  'The text of your messages. It is encrypted in your browser before it is sent, and only the browsers of the people in the conversation can decrypt it.',
  'The keys that encrypt each conversation. The server stores them only in encrypted form.',
  'The name and description of your groups.',
  'Your private keys. They are created in your browser and stored on the server only after being encrypted with a key derived from your password.',
  'Your password. It is never sent to the server, so the server cannot read or recover it.',
];

const visible = [
  'Your username, email address, public keys, and when you created your account. Others can find you by your exact email address only if you turn that on in your account.',
  'Who your friends are, and the friend requests you send and receive.',
  'Who talks to whom: which conversations and groups exist, who is in each one, who the group admins are, and when people join or leave.',
  'When each message is sent, who sent it, and how large it is.',
  'When you sign in, when you use the app, and when you are connected to receive messages.',
  'Your IP address and the requests your browser makes, which the server writes to its logs.',
  'Whether you have turned on two-factor authentication.',
];

const limits = [
  {
    title: 'No forward secrecy.',
    text: 'Each conversation uses one key for all of its messages, and it gets a new key only when the members of a group change or someone in it resets their password. If a key is ever exposed, every message encrypted with it can be read, including older ones. If your password and your encrypted private keys are exposed together, all of your conversations can be read.',
  },
  {
    title: 'You trust the server for public keys.',
    text: 'The server hands out the public keys that messages are encrypted to. A dishonest server could hand out its own keys instead, unless you confirm your contacts’ keys with them in person or on a call.',
  },
  {
    title: 'The server controls delivery.',
    text: 'Even when it cannot read your messages, it could delay, drop, or withhold them.',
  },
];

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="mt-8">
      <h2 className="text-base font-semibold">{title}</h2>
      {children}
    </section>
  );
}

function List({ items }: { items: string[] }) {
  return (
    <ul className="mt-3 list-disc space-y-2 pl-5 text-sm leading-6 text-muted">
      {items.map((item) => (
        <li key={item}>{item}</li>
      ))}
    </ul>
  );
}

export default function Privacy() {
  return (
    <main className="min-h-dvh bg-canvas px-5 py-10 text-fg sm:py-14">
      <article className="mx-auto max-w-2xl">
        <Link to="/chats" className="text-xs text-accent hover:underline">
          ← Back to chats
        </Link>
        <h1 className="mt-4 text-2xl font-semibold tracking-tight">What the server can see</h1>
        <p className="mt-3 text-sm leading-6 text-muted">
          Messages are end-to-end encrypted: they are encrypted and decrypted in your browser, and
          the server stores only encrypted copies it cannot read. The server still needs some
          information to run the service, and the encryption has limits. This page lists both.
        </p>

        <Section title="What the server cannot read">
          <List items={encrypted} />
        </Section>

        <Section title="What the server can see">
          <p className="mt-2 text-sm leading-6 text-muted">
            This information, called metadata, is not encrypted end-to-end:
          </p>
          <List items={visible} />
        </Section>

        <Section title="What encryption does not protect">
          <ul className="mt-3 space-y-3 text-sm leading-6 text-muted">
            {limits.map((limit) => (
              <li key={limit.title}>
                <strong className="font-medium text-fg">{limit.title}</strong> {limit.text}
              </li>
            ))}
          </ul>
        </Section>

        <Section title="On your device">
          <p className="mt-3 text-sm leading-6 text-muted">
            Decrypted messages and your unlocked private keys are kept only in the memory of the
            open tab. They are cleared when you sign out or reload the page, which is why you need
            to sign in again after a reload.
          </p>
        </Section>
      </article>
    </main>
  );
}
