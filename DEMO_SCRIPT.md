# Live demo talk track

## Part A: the real system (about 4–5 minutes)

Start it in VS Code: Run and Debug, then choose **START EVERYTHING (servers + Alice + Bob)**, then press F5.
This opens two terminals (storage server, key server) and two app windows (Alice, Bob).
Arrange the screen so both server terminals and one app window are visible.

1. **Explain the pieces (~45 s).** "The storage server only ever stores encrypted chunks on disk (the
   `server_storage` folder). The key server hands out keys without seeing the files. Each user runs this app."
2. **Alice uploads (~1 min).** In Alice's window, click Upload files, go to `demo_files\alice` and select all 4 files.
   Point at the server terminal: every chunk is new. Point at "file starts with %PDF" vs "server stores <random bytes>".
3. **Bob uploads the same and edited files (~1.5 min).** In Bob's window, upload `demo_files\bob`.
   The paper: 0 chunks sent. Your edited RS4 slides: only 17 of 121 sent. The status line shows the overall % saved.
   Point at the server log lines saying "N new chunks received, M not sent (already stored)".
4. **Server-aided mode (~1 min).** Switch Encryption to "Server-aided", upload a file, and point at the
   key-server terminal: "got 32 keys ... RATE LIMITED". That is the rate limit that slows attackers.
   (Both users must use the same encryption mode and chunking to deduplicate with each other.)
5. **Download (~30 s).** In Bob's window, select a file, click Download, and point at "identical to the original (SHA-256 matches)".
6. Optional: open `server_storage\chunks` in File Explorer and show it is just .bin files of ciphertext.

Use your own files too: any file you pick works.

## Part A2: attack the live system (about 3–4 minutes)

`START_DEMO.bat` also opens the **Attacker** window.

1. **Victim with convergent encryption (~1 min).** In Alice's window (Encryption: Convergent), click
   **Create payslip...** and type a salary, e.g. 87250. In the Attacker window, keep victim "Alice",
   the full range 50,000–200,000, and Method "Offline guessing". Click **Start attack**.
   It finds the salary in a few seconds at about 10,000 guesses/s.
   Point at the storage server: `WARNING mallory has asked about 33,000 chunks without uploading them`.
2. **Victim with server-aided encryption (~1 min).** In Bob's window switch Encryption to
   **Server-aided**, then **Create payslip...**, e.g. 123456. In the Attacker window set victim "Bob" and
   run **Offline guessing** on the full range: **Not found**, because offline guessing no longer works.
3. **Attacker uses the key server (~1 min).** Method "Ask the key server", **One account**,
   range 123,000–124,000 (an attacker with inside knowledge). Found after about 20 s at about 23 guesses/s,
   with the key server window showing `RATE LIMITED`. The "Time for whole range" box shows about 2 hours.
4. **Fake accounts (~30 s).** Same, with **New fake account for every request**: about 4 s at about 110/s.
   The key server log shows mallory1, mallory2, and so on. "A per-user limit alone is beaten by fake accounts;
   you also need a global limit and real authentication."

## Part B: scripted demo of the attacks (about 4 minutes)

Run **Scripted demo (attacks, race)** and use steps 3–5 below (race, CE attack, server-aided attack).
Steps 1–2 repeat Part A, so you can skip them with Enter if you already showed the app.

---

# Scripted demo talk track (about 7–8 minutes on its own)

The program runs for about 1 minute in total. The rest of the time is you explaining.
It stops before every step and waits for Enter, so read the box on screen, explain,
then press Enter and talk while it runs.

## Before recording

- Open PowerShell in `secure-dedup-transfer-final`, make the window large, and zoom in (Ctrl + scroll).
- Run `python -m unittest tests.test_core tests.test_new` once to make sure everything works.
- Pick a salary to type in at Step 4 (for example 87250).
- Start recording, then run: `python scripts/demo.py`

## 0. Intro, before pressing anything (~45 s)

"This is my system running live. There is a storage server, a key server and the clients,
all on this laptop. The files you will see are real files from my course folder:
Alice has four files, and Bob has an exact copy of one, an edited version of my RS4 slides,
a re-exported study guide and an unrelated PDF."
Optional: show the `demo_files/alice` and `demo_files/bob` folders in File Explorer.

## 1. Real files, fixed chunks (~1.5 min)

Before Enter: explain chunk, then key = SHA-256(chunk), then encrypt, then ask the server "do you have it?", then send only missing chunks.
After it runs, point at:
- Bob's copy of the paper: **0 / 72 chunks sent**. Same file, same ciphertext, so nothing to send.
- The study guide re-export: only **2 / 21** sent.
- The RS4 slides: **126 / 126** sent, even though it is mostly the same deck. Fixed chunks break when content shifts.
- Overall about **20% saved**, and Bob's download matches byte for byte.
- The plaintext vs ciphertext line: the server never sees "%PDF..."; it only sees random-looking bytes.

## 2. Content-defined chunking (~1.5 min)

Before Enter: "Fixed chunks cut every 64 KB, so one inserted byte moves every boundary after it.
Content-defined chunking cuts where the content itself says to, using a rolling hash,
so after an edit the boundaries line up again." (This was Aditya's suggestion.)
After it runs, point at:
- Bob's RS4 slides: **17 / 121** chunks sent instead of 126 / 126.
- Total saved jumps from about **20% to about 56%**. Part of that is also repeated images inside the slide deck itself.
- Unrelated files (Update 2) still upload in full, as they should.

## 3. Race: four people upload the same file at once (~1 min)

Before Enter: "Adithyakrishna asked what happens if two people upload the same file at the same time.
They both ask 'do you have these chunks?' before either finishes, so both are told 'no'."
After it runs:
- Without the fix: about **288 chunks sent for a 72-chunk file**, 13 MB wasted. The server still stores one copy.
- With the fix: the first client claims the chunks, the others are told "pending" and wait, so **72 sent**.
- Trade-off: "pending" also tells someone that another user is uploading that chunk right now.

## 4. Attack on convergent encryption (~1.5 min)

Before Enter: explain the threat: the attacker knows the payslip template, not the salary.
Convergent encryption is deterministic, so the attacker can build every possible payslip and ask the server.
Type the salary when asked. Then, while it counts up:
"Each guess is just a hash and an encryption on my own machine, so it runs at over 10,000 guesses per second."
After it finds it: "Found the exact salary in a few seconds. This is the core weakness of convergent encryption."

## 5. Server-aided encryption (~1.5 min, the program runs ~45 s)

Before Enter: "Now keys come from a key server via an oblivious PRF. The key server never sees the file,
but it can rate-limit how many keys each user gets. Here: 10 keys per second."
While it runs, narrate each line:
- Offline guess: **NO**. Hashing the file no longer gives the key.
- One identity: about **14 guesses/s** (the first burst is fast, then it is throttled), which is about 90 minutes per salary instead of 4 seconds.
- New identity each time: back to about **108/s**. The per-user limit is bypassed (Rahil and Tristan's point).
  It stops at ~108 only because my laptop's key server can't sign faster.
- Add a global limit: back down to about **25/s**.
- Narrow search: an attacker who already knows the salary to within ±200 still finds it in ~15 s.
  "So server-aided encryption makes attacks much slower, but not impossible."

## 6. Summary table (~30 s)

Read the summary table on screen. Close with the trade-off: more privacy costs upload time,
and you need both per-user and global limits plus authenticated users.

## If you need more time

- Re-run Step 1 with your own files: put any files in `demo_files/alice` and `demo_files/bob`.
- Show a chart from `results_new/plots` after Steps 2, 3 and 5.
- Run the tests on camera (`python -m unittest -v tests.test_core tests.test_new`, ~8 s, 18 tests).
