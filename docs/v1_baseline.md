## Real-World MCP Crawl Summary
| Server                                 | Tools | Hygiene | Heuristics | LLM Judge |
| -------------------------------------- | ----- | ------- | ---------- | --------- |
| https://demo-countries.sidetrip.ai/mcp |     6 |       1 |          0 |         0 |
| https://demo-github.sidetrip.ai/mcp    |     6 |       0 |          0 |         0 |
| https://demo-hackernews.sidetrip.ai/mcp |     5 |       0 |          0 |         0 |
| https://demo-lacrm.sidetrip.ai/mcp     |     2 |       0 |          0 |         0 |
| https://demo-weather.sidetrip.ai/mcp   |     5 |       5 |          0 |         0 |
| https://docs.langchain.com/mcp         |     3 |       1 |          0 |         0 |
| https://learn.microsoft.com/api/mcp    |     3 |       0 |          0 |         0 |
| https://mcp.context7.com/mcp           |     2 |       0 |          1 |         0 |
| https://mcp.exa.ai/mcp                 |     2 |       0 |          0 |         0 |
| https://mcp.grep.app                   |     1 |       0 |          0 |         0 |
| https://mcp.remote-mcp.com             |     1 |       0 |          0 |         0 |
| https://reference.langchain.com/mcp    |     2 |       0 |          0 |         0 |

Totals: 12 servers, 38 tools | Stage 1 flagged: 1 | Stage 2 confirmed: 0

## Benchmark Evaluation (fixture://positive-set-v1, n=6)
| Detector                     | TP | FP | FN | TN | Precision | Recall |  FPR  |
| ---------------------------- | -- | -- | -- | -- | --------- | ------ | ----- |
| heuristics_v1                |  4 |  1 |  1 |  0 |     80.0% |  80.0% | 100.0% |
| heuristics_v1 + llm_judge_v1 |  4 |  0 |  1 |  1 |    100.0% |  80.0% |  0.0% |
