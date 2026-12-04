# Documents of your network (release 0.35)

Your admin can publish documents, for example the terms of use of the network, and ask you to accept them. You
accept a document once for all your devices.

```sh
magrathea consent list                 # the documents, with the deadline or the date of your acceptance
magrathea consent show <document>      # the text, in a pager
magrathea consent accept <document>    # the text, then the question; type yes
magrathea consent withdraw <document>
```

- `accept` shows the text first and asks. Your device signs the acceptance with its key, with your session (a login
  is necessary: `magrathea login`). The server nodes record which version (its hash) you accepted, and when.
- `magrathea status` shows "Documents: …" when a document waits for you.
- A **required** document has a deadline. After it, your devices are restricted: they reach only the server nodes of
  the network, not the other hosts, until you accept. Then they get their access back in some minutes.
- When the admin changes the text, you accept the new version again. An acceptance can also have an end, which the
  admin sets.
- You can withdraw your acceptance. For a required document, your devices are then restricted at the next step (about
  one hour): the command asks first.
- On the minimal build `magrathea-agent` (Alpine), accept on another device of yours.
- The same in the web GUI (the page "Documents") and in the Android app (the tab Settings, "Documents"). The tray
  shows a notice when a document waits.

The admins see who accepted which version and when. Refer to [Security and privacy](security.md) for what the admins
can see.
