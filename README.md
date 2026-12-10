# pymssql Static Analyzer

A static analyzer that finds SQL injection risks in the Bullwheel Frappe app, which queries SQL Server through a pymssql wrapper. It reads Python source only and never connects to a database.

## How it works

1. **Find sinks:** every call to the wrapper's `sql()` method, plus any direct pymssql call that bypasses it.
2. **Audit the wrapper:** check that query parameters are never formatted into the SQL text.
3. **Rebuild queries:** model each query as constant SQL with holes for variable parts, following helper methods, class attributes and guards such as allow-list checks.
4. **Trace sources:** follow each untrusted value back through its callers to request data.
5. **Classify and report:** rate each value by where it lands in the SQL, and write the results.

## Usage

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/). Run commands from the project root.

By default, the code to analyze goes in `test_project_directory/`. Set the location of the wrapper's source file (`wrapper_path` and `package_roots`), along with sources and sanitizers, in [`src/config.yaml`](src/config.yaml).

### Analyze

```sh
uv run python src/main.py
```

| Output | Contents |
|---|---|
| `sink_sites.csv` | Every sink site, without verdicts |
| `findings.csv` | Every site, with its verdict and reason |
| `findings.sarif` | Findings in SARIF 2.1.0 |

### Score against hand labels

```sh
uv run python src/score.py template test_project_directory evaluation/labels/original.csv
# Fill in the label, pattern and build_lines columns, then:
uv run python src/score.py score
```

Labels are `safe`, `vulnerable` or `risky-but-guarded`. To score other tools, add their SARIF files to [`evaluation/evaluation.yaml`](evaluation/evaluation.yaml). Results go to `evaluation/results.csv` and `evaluation/errors.csv`.

### Test

```sh
uv run python -m unittest discover -s tests -t .
```

## Limitations

Second-order injection, `frappe.enqueue` and the contents of nested `EXEC` strings are not analyzed. Framework behavior that is not modeled, such as Frappe converting argument types, can cause false positives.

## Literature

The design draws on these papers. None of them analyzes Python; as they do for their languages, the analyzer first parses the source into a syntax tree, using Python's `ast` library.

| Paper | Used for |
|---|---|
| Livshits and Lam, *Finding Security Vulnerabilities in Java Applications with Static Analysis*, USENIX Security 2005 | Sink, source and sanitizer specification; context sensitivity |
| Jovanovic, Kruegel and Kirda, *Pixy: A Static Analysis Tool for Detecting Web Application Vulnerabilities*, IEEE S&P 2006 | Constant tracking, path pruning, conservative defaults |
| Xie and Aiken, *Static Detection of Security Vulnerabilities in Scripting Languages*, USENIX Security 2006 | Symbolic evaluation, guard recognition, ablation |
| Gould, Su and Devanbu, *Static Checking of Dynamically Generated Queries in Database Applications*, ICSE 2004 | Query hotspots and query models |
| Halfond and Orso, *AMNESIA: Analysis and Monitoring for NEutralizing SQL-Injection Attacks*, ASE 2005 | Query models with placeholders; reading SQL as the database does |
| Wassermann and Su, *Sound and Precise Analysis of Web Applications for Injection Vulnerabilities*, PLDI 2007 | Classifying where untrusted values land |
| Gupta, Govil and Singh, *Static Analysis Approaches to Detect SQL Injection and Cross Site Scripting Vulnerabilities in Web Applications: A Survey*, ICRAIE 2014 | Terminology |

The attack type names in reports come from Halfond, Viegas and Orso, *A Classification of SQL Injection Attacks and Countermeasures*, 2006.
