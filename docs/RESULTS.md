# Results

Experiments ran in December 2026. Hypotheses and pass rules were written down before each main run; those original notes are not included here. Scores are first-try passes.
Each comparison uses the same hidden cases with and without lessons. Results marked *exploratory* were not planned in advance.
Samples are small, so treat all of this as early evidence.

**Models:** Llama 3.1 8B ("Llama") and Qwen3-Coder 30B ("Qwen"), both running locally.

**Two ways of showing lessons:** *global* shows the best-matching lessons from any task family. *Scoped* only shows lessons from the
same family.

## What worked

**Scoped lessons helped on the date tasks (E4c, Llama).**

| Task family | No lessons | Global | Scoped |
|---|---|---|---|
| Dates in an unstated format | 0/12 | 10/12 | **9/12** |
| Dates in a stated format (ISO) | 6/9 | 6/9 | 6/9 |
| General algorithms | 8/9 | 4/9 | 7/9 |

A new identity on fresh cases repeated the scoped date result: **11/12 against 0/12**.

**Lessons lasted across sessions (E3, Llama).** In a new process, an identity using its own saved lessons scored 13/15 on date tasks,
against 0/15 without them.

**Some lessons moved between models.** A date lesson from Llama took Qwen from 0/12 to 12/12 (E3), but this has not been replicated:
the later attempt could not test it because Llama failed to learn a lesson. In the other direction, lessons from Qwen took Llama from
0/21 to 8/21 across two families (E10, p = 0.0017), mostly from date tasks. This does not show that lessons transfer between models in general.

## What did not work

- **Money formats mostly did not transfer.** Lessons about parsing amounts gave 0/9 against 0/9 on related tasks (E3, Llama).
- **Global lessons can do harm.** In E3, Llama fell from 8/9 to 1/9 on ISO dates after seeing lessons about another date format
  (p = 0.0017). The size of that drop did not repeat in E4 or E4c. Pooled across runs, global lessons still did worse on ISO dates and
  algorithms (*exploratory*). Qwen showed no such harm in its one run.
- **The main result did not extend to lab-volume tasks.** In E9c, Llama got lessons written by Qwen for a different made-up format. All
  five ways of choosing lessons failed the planned benefit test, **including scoped** (3/12 against 0/12). The right lesson was shown, but the
  model rarely applied it.
- **Choosing lessons without family labels is unsolved.** Simple text matching and a small-model judge failed on fresh tasks (E5c).
  Two later methods chose well in an offline test (E9a), but both failed in E9c.
- **Learning is unreliable on the small model.** Llama learned the date lesson in 7 of 10 tries and the money lesson in 2 of 10 (E6a).
  More detailed feedback gave 6/10 against 3/10 on money, which was not statistically significant (E6b, p = 0.19).

## Limits

- Tasks are small, synthetic Python functions.
- Most groups have only 9 to 15 attempts.
- Scoped lessons depend on tasks already being labelled by family.
- One retry with feedback often closes the gap, so the main benefit is first-try success.
- The raw experiment databases and the model router are not included.
