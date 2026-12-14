# Design note (fill in for submission)

## What worked
- 

## What failed and how it was fixed
- 

## Evaluation summary
Copy the rows from `evaluation/results.csv` (at least two prompt versions and two retrieval settings).

| Label | Precision | Recall | F1 | FP rate | Vuln recall | Report validity |
|---|---|---|---|---|---|---|
| | | | | | | |

## LangGraph vs Microsoft Agent Framework (one page)

| Aspect | LangGraph (`services/orchestrator/graph.py`) | Agent Framework (`services/pr_gate_agent/maf_agent.py`) |
|---|---|---|
| Lines of code for the chain | | |
| State handling | Typed state with reducers (`candidate_findings` merged across parallel branches) | |
| Branching, retries, fail closed | Conditional edges; bounded report rebuild loop | |
| Human-in-the-loop | `interrupt()` in `human_review`, resumed with `Command(resume=...)` | |
| Checkpointing | SQLite / memory checkpointer per scan thread | |
| Parallelism | `Send` fan-out per file group | `ConcurrentBuilder` |
| Observability | JSON logs + App Insights, correlation id | |
| Deployment | Container App behind FastAPI | |
| Versions used | langgraph 1.3.3 | agent-framework 1.27.0 |

## Trade-offs and improvement ideas
- 
