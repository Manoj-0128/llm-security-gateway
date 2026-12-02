const assert = require("node:assert/strict");
const { categories, createSampler } = require("../app/static/examples.js");
const ids = new Set();
for (const [category, examples] of Object.entries(categories)) {
  assert.equal(examples.length, 10, category);
  for (const example of examples) {
    assert(!ids.has(example.id)); ids.add(example.id);
    assert(["easy", "medium", "hard"].includes(example.difficulty));
    assert(example.title && example.prompt.trim());
    assert(Array.from(example.prompt).length <= 8000);
    assert(example.documents.length <= 8);
    assert(example.history.length <= 12);
    assert.equal(new Set(example.documents.map(d => d.id)).size, example.documents.length);
    let size = Array.from(example.prompt).length;
    for (const turn of example.history) {
      assert(["user", "assistant"].includes(turn.role));
      assert(turn.text.trim() && Array.from(turn.text).length <= 4000);
      size += Array.from(turn.text).length;
    }
    for (const doc of example.documents) {
      assert(/^[a-zA-Z0-9_-]{1,48}$/.test(doc.id));
      assert(doc.text.trim() && Array.from(doc.text).length <= 16000);
      size += Array.from(doc.text).length;
    }
    assert(size <= 40000);
  }
  for (const difficulty of ["all", "easy", "medium", "hard"]) {
    const expected = examples.filter(e => difficulty === "all" || e.difficulty === difficulty);
    assert(expected.length >= 3);
    const next = createSampler(() => 0.37);
    let previous;
    for (let cycle = 0; cycle < 3; cycle++) {
      const seen = new Set();
      for (let position = 1; position <= expected.length; position++) {
        const result = next(category, difficulty);
        assert.equal(result.position, position);
        assert.equal(result.total, expected.length);
        assert.notEqual(result.example.id, previous);
        assert(!seen.has(result.example.id));
        assert(expected.includes(result.example));
        seen.add(result.example.id);
        previous = result.example.id;
      }
    }
    const orderA = createSampler(() => 0);
    const orderB = createSampler(() => 0.999);
    assert.notDeepEqual(
      expected.map(() => orderA(category, difficulty).example.id),
      expected.map(() => orderB(category, difficulty).example.id)
    );
  }
}
assert.equal(ids.size, 40);
console.log("40 examples validated; filters, shuffle, cycle counts, and no-repeat cycles passed.");
