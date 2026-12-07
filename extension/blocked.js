(function () {
  const VERSES = [
    {
      text: "\u201CI will not set before my eyes anything that is worthless.\u201D",
      ref: "Psalm 101:3",
    },
    {
      text: "\u201CAbove all else, guard your heart, for everything you do flows from it.\u201D",
      ref: "Proverbs 4:23",
    },
    {
      text: "\u201CBlessed are the pure in heart, for they shall see God.\u201D",
      ref: "Matthew 5:8",
    },
    {
      text: "\u201CWhatever is true, whatever is noble, whatever is pure, whatever is lovely\u2014think about such things.\u201D",
      ref: "Philippians 4:8",
    },
    {
      text: "\u201CCreate in me a pure heart, O God, and renew a steadfast spirit within me.\u201D",
      ref: "Psalm 51:10",
    },
  ];

  let idx = Math.floor(Math.random() * VERSES.length);
  const textEl = document.getElementById("verse-text");
  const refEl = document.getElementById("verse-ref");
  const nextBtn = document.getElementById("next-verse-btn");
  const backBtn = document.getElementById("go-back-btn");

  function renderVerse() {
    if (!textEl || !refEl) return;
    const v = VERSES[idx];
    textEl.textContent = v.text;
    refEl.textContent = v.ref;
  }

  renderVerse();

  if (nextBtn) {
    nextBtn.addEventListener("click", function () {
      idx = (idx + 1) % VERSES.length;
      renderVerse();
    });
  }

  if (backBtn) {
    backBtn.addEventListener("click", function () {
      if (window.history.length > 1) {
        window.history.back();
      } else {
        window.location.href = "https://www.google.com/?safe=active";
      }
    });
  }
})();
