"""Run the complete offline suites with the two real replay databases mounted."""
from pathlib import Path
import subprocess
import sys
from bench import S, V, image


def run():
    base = ["docker","run","--rm","--pull","never","--network","none","-w","/opt/contest",
            "-e","OPENAI_API_KEY=","-e","OPENAI_MODEL=[]","-e","PYTHONDONTWRITEBYTECODE=1",
            "-e","PYTEST_DISABLE_PLUGIN_AUTOLOAD=1","-e","PYTHONPATH=/offline-pytest:/opt/contest"]
    for local, remote in [(S,"/opt/contest"),(V/"tools/pytest","/offline-pytest")] + [
            (V/"runs/phase3/standard"/case,"/replay/"+case) for case in ("muddywater","apt29-adfs")]:
        base.extend(["--mount",f"type=bind,source={local},target={remote},readonly"])
    for suite, args in [("unit",["unittest","discover","-s","tests","-v"]),
                        ("pytest",["pytest","-q","-p","no:cacheprovider","tests"])]:
        path = V / ("phase3-" + suite + ".log")
        with path.open("wb") as out:
            result = subprocess.run(base + ["--entrypoint","python",image,"-B","-m"] + args,
                                    stdout=out, stderr=subprocess.STDOUT)
        print(path.read_text("utf8")[-2500:], flush=True)
        if result.returncode:
            sys.exit(result.returncode)


if __name__ == "__main__":
    run()
