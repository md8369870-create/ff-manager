(() => {
  const $ = (id) => document.getElementById(id);

  // UID: শুধু সংখ্যা, সর্বোচ্চ ১২
  document.querySelectorAll("input[data-uid]").forEach((input) => {
    input.addEventListener("input", () => {
      input.value = input.value.replace(/\D/g, "").slice(0, 12);
    });
  });

  const startBtn = $("startBtn");
  if (!startBtn) return; // PIN পেজে এখানে কিছু নেই

  const csrf = $("csrf").value;

  // ZIP বাছাই করলে ফাইলের নাম দেখানো
  $("archive").addEventListener("change", (e) => {
    const f = e.target.files[0];
    $("fileName").textContent = f ? f.name : "কোনো ফাইল বাছাই করা হয়নি";
  });

  const setProgress = (pct, text) => {
    $("bar").style.width = pct + "%";
    $("stage").textContent = text;
    $("stage").style.color = "";
  };

  const fail = (msg) => {
    $("stage").textContent = "ত্রুটি: " + msg;
    $("stage").style.color = "var(--bad)";
    startBtn.disabled = false;
  };

  const send = (fd) => fetch("/api/start", {
    method: "POST",
    body: fd,
    headers: { "X-CSRF-Token": csrf },
  });

  startBtn.addEventListener("click", async () => {
    const file = $("archive").files[0];
    const uid = $("uid").value.trim();

    if (!file) return fail("প্রথমে একটি ZIP ফাইল নির্বাচন করুন।");
    if (!/^\d{6,12}$/.test(uid)) return fail("UID ৬ থেকে ১২ সংখ্যার হতে হবে।");

    const fd = new FormData();
    fd.append("archive", file);
    fd.append("uid", uid);
    fd.append("csrf_token", csrf);

    startBtn.disabled = true;
    $("resultCard").hidden = true;
    setProgress(5, "ফাইল আপলোড হচ্ছে...");

    try {
      let res = await send(fd);
      if (res.status === 409) {
        const data = await res.json();
        if (!window.confirm(data.error + "\nতবুও পরিবর্তন করবেন?")) {
          return fail("পরিবর্তন বাতিল হয়েছে।");
        }
        fd.append("confirm_change", "1");
        res = await send(fd);
      }
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "অজানা ত্রুটি");
      poll(data.job_id);
    } catch (err) {
      fail(err.message);
    }
  });

  function poll(jobId) {
    const timer = setInterval(async () => {
      try {
        const r = await fetch("/api/job/" + jobId);
        const data = await r.json();
        if (!r.ok) throw new Error(data.error || "অজানা ত্রুটি");

        setProgress(data.percent, data.stage);

        if (data.status === "done") {
          clearInterval(timer);
          showResult(data.result);
          await loadAccounts();
          setProgress(100, "সম্পন্ন হয়েছে ✓");
          startBtn.disabled = false;
        } else if (data.status === "error") {
          clearInterval(timer);
          fail(data.error);
        }
      } catch (err) {
        clearInterval(timer);
        fail(err.message || "সংযোগ বিচ্ছিন্ন হয়েছে।");
      }
    }, 700);
  }

  function showResult(r) {
    $("resultCard").hidden = false;
    $("summary").textContent =
      `${r.filename} থেকে ${r.imported} টি অ্যাকাউন্ট যোগ হয়েছে। ` +
      `টার্গেট UID: ${r.target} (লক করা হয়েছে)।`;

    $("dupBox").hidden = r.duplicates.length === 0;
    $("dupList").textContent = r.duplicates.join(", ");

    $("errBox").hidden = r.errors.length === 0;
    const list = $("errList");
    list.replaceChildren();
    r.errors.forEach((msg) => {
      const li = document.createElement("li");
      li.textContent = msg; // textContent: HTML ইনজেকশন থেকে নিরাপদ
      list.appendChild(li);
    });
  }

  async function loadAccounts() {
    const r = await fetch("/api/accounts");
    const data = await r.json();
    if (!r.ok) return;
    $("totalCount").textContent = data.total;

    const body = $("accountsBody");
    body.replaceChildren();

    if (data.accounts.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 4;
      td.className = "muted";
      td.textContent = "এখনও কোনো অ্যাকাউন্ট নেই।";
      tr.appendChild(td);
      body.appendChild(tr);
      return;
    }

    data.accounts.forEach((a) => {
      const tr = document.createElement("tr");

      const uidTd = document.createElement("td");
      uidTd.className = "mono";
      uidTd.textContent = a.uid;

      const nameTd = document.createElement("td");
      nameTd.textContent = a.nickname;

      const groupTd = document.createElement("td");
      groupTd.textContent = a.group_name;

      const statusTd = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = "badge badge-" + a.status;
      badge.textContent = a.status;
      statusTd.appendChild(badge);

      tr.append(uidTd, nameTd, groupTd, statusTd);
      body.appendChild(tr);
    });
  }

  loadAccounts();
})();
