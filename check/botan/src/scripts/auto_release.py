#! /bin/python3

"""
Automate release process of Botan-CCN in order to generate a unique package containing the handbook, compiled binaries
for Linux and/or Windows, pdf reference guide, the current Botan-CCN repository, results of the execution of the tests,
and other release items
"""

import logging
import tempfile
import subprocess
import os
import sys
import platform
import zipfile
from typing import List

# Set up log
log = logging.getLogger()
log.addHandler(logging.StreamHandler())
log.setLevel(logging.DEBUG)

# Constants
BOTAN_BASE_PATH = "../../"
BOTAN_VERSION_FILE = "src/build-data/version.txt"
BOTAN_REPO_HTTPS = "https://git/Tooling/Botan-CCN.git"
BOTAN_REPO_SSH = "ssh://git@git/Tooling/Botan-CCN.git"
RELEASE_FOLDER = "./release/"
MAKE_NUM_JOBS_LIN = 16
MAKE_NUM_JOBS_MAC = 4


# Auxiliary functions
def debug_log(func):
    """
    Decorator to add debug log line at the beginning and at the end of the function call
    """

    def wrapped(*args, **kwargs):
        log.info(f"{func.__name__}(args={args},kwargs={kwargs})")
        result = func(*args, **kwargs)
        log.debug(f"{func.__name__} returned {result}")
        return result

    return wrapped


@debug_log
def parse_botan_version_file(path: str) -> dict:
    """
    Get dictionary with botan version parameters from path to version file
    """
    verdata = {}
    with open(path) as f:
        for line in f.readlines():
            try:
                key, value = line.rstrip("\n").split(" = ")
                verdata[key] = value
            except ValueError:
                continue
    return verdata


@debug_log
def get_vsvars_environment(architecture="x64") -> dict:
    """
    Returns a dictionary containing the environment variables set up by vsvars32.bat architecture - Architecture to pass
    to vcvarsall.bat. Normally "x86" or "amd64" win32-specific
    """
    result = None
    python = sys.executable

    for vcvars32 in [
        # VS2017 Pro
        "C:\\Program Files\\Microsoft Visual Studio\\2019\\Professional\\Common7\\Tools\\vcvars64.bat",
        # Build Tools for VS2019
        "C:\\Program Files (x86)\\Microsoft Visual Studio\\2017\\BuildTools\\VC\\Auxiliary\\Build\\vcvars64.bat",
        # VS2017 Community edition
        "C:\\Program Files (x86)\\Microsoft Visual Studio\\2019\\Community\\VC\\Auxiliary\\Build\\vcvars64.bat"
    ]:
        if os.path.isfile(vcvars32):
            subprocess_str = (f'("{vcvars32}" {architecture}>nul)&&"{python}" -c '
                              f'"import os; print(repr(os.environ))"')
            log.debug(f"subprocess_str = {subprocess_str}")
            process = subprocess.Popen(subprocess_str, stdout=subprocess.PIPE, shell=True)
            stdout, _ = process.communicate()
            exitcode = process.wait()
            if exitcode == 0:
                result = eval(stdout.decode('ascii').strip('environ'))
    if not result:
        raise Exception("Couldn't find/process vcvars64 batch file")

    return result


@debug_log
def get_current_commit_id() -> str:
    git_label = subprocess.check_output(["git", "rev-parse", "HEAD"]).strip().decode("utf-8")
    return git_label


@debug_log
def get_current_branch() -> str:
    current_branch = subprocess.check_output(["git", "branch", "--show-current"]).strip().decode("utf-8")
    return current_branch


@debug_log
def git_is_up_to_date() -> bool:
    str_out = subprocess.check_output(["git", "fetch", "--dry-run"]).strip().decode("utf-8")
    log.debug(f"git fetch --dry-run: {str_out}")
    return not bool(str_out)


@debug_log
def zip_files(in_files: List[str], out_file: str):
    """
    Zip input files into given output file path
    """
    with zipfile.ZipFile(out_file, 'w', zipfile.ZIP_DEFLATED) as zipobj:
        for f in in_files:
            zipobj.write(f)


@debug_log
def zipdir(in_dir: str, out_file: str):
    """
    Zip input directory into given output file path
    """
    with zipfile.ZipFile(out_file, 'w', zipfile.ZIP_DEFLATED) as zipobj:
        for root, dirs, files in os.walk(in_dir):
            for file in files:
                zipobj.write(os.path.join(root, file),
                             os.path.relpath(os.path.join(root, file),
                                             os.path.join(in_dir, '..')))


@debug_log
def targz_files_linux(in_files: List[str], out_file: str):
    """
    Tar + gz input files given output file path
    """
    subprocess.check_output(f"tar -zcvf {out_file} {' '.join(in_files)}".split())


def check_answer_continue(ans: str, default_yes=True):
    """
    Check user answer to input to decide whether to continue or not with the execution, and abort execution if needed
    """
    default_no = not default_yes
    parsed_ans = ans.lower()
    if (default_yes and "n" in parsed_ans) or (default_no and not "y" in parsed_ans):
        log.warning("Aborting execution")
        sys.exit()


# MAIN
if __name__ == '__main__':
    # Start up
    log.info("Exporting Botan-CCN!")
    log.debug(f"Changing directory to Botan base path ({BOTAN_BASE_PATH})")
    os.chdir(BOTAN_BASE_PATH)
    log.info(f"Changed working directory to '{os.getcwd()}'")
    if not os.path.exists(RELEASE_FOLDER):
        os.makedirs(RELEASE_FOLDER)
        log.info(f"Created release folder: {RELEASE_FOLDER}")

    # Get version data
    ver = parse_botan_version_file(BOTAN_VERSION_FILE)
    major = ver["release_major"]
    minor = ver["release_minor"]
    patch = ver["release_patch"]
    r = ver["release_type"].replace("BotanCCN", "").replace("'", "")
    log.info(f"\tVersion: {major}.{minor}.{patch} ")
    log.info("\tTimestamp: {}".format(ver["release_datestamp"]))
    log.info("\tType: {}".format(ver["release_type"]))
    log.info("\tABI version: {}".format(ver["release_so_abi_rev"]))

    # Get commit id
    git_label = get_current_commit_id()
    log.info("\tGit ID: {}".format(git_label))

    # Get current branch
    git_branch = get_current_branch()
    log.info(f"\tGit branch: {git_branch}")
    if git_branch != "master":
        answer = input("Not in master branch. Do you want to continue? (y/N)")
        check_answer_continue(answer, default_yes=False)

    # Check if git is up to date
    if not git_is_up_to_date():
        answer = input("Git is not up to date. Do you want to continue? (y/N)")
        check_answer_continue(answer, default_yes=False)

    # Determine release folder name
    folder_name = f"Botan-CCN_{major}.{minor}.{patch}_{r}_{git_label[:10]}"

    # Windows.
    # Items: win zip, win debug zip, test_results_short_run.txt (win), Source_Repo.zip
    if sys.platform == "win32":
        log.info("Compile Target: Windows")
        try:
            osname = f"Win{platform.release()}"
            # MS VS compiler env
            log.info("Loading MS VS compiler environment variables")
            vsvars_env = get_vsvars_environment()
            for envvar_name, envvar_key in vsvars_env.items():
                os.environ[envvar_name] = envvar_key
            # Compilation
            log.info("Configuring Botan-CCN project (with debug symbols)")
            subprocess.check_output("python configure.py --module-policy=ccn --verbose --with-debug-info".split())
            log.info("Compiling Botan-CCN project (with debug symbols)")
            subprocess.check_output('jom'.split(), stderr=subprocess.DEVNULL)

            # Zips
            win_zip = os.path.join(RELEASE_FOLDER, f"{folder_name}_{osname}.zip")
            log.info(f"Creating zip {win_zip}")
            zip_files(["botan.dll", "botan-cli.exe", "botan-test.exe"], win_zip)

            win_deb_zip = os.path.join(RELEASE_FOLDER, f"{folder_name}_{osname}_debug.zip")
            log.info(f"Creating zip {win_deb_zip}")
            zip_files(["botan.pdb", "botan-cli.pdb", "botan-test.pdb"], win_deb_zip)

            # Run tests (short run)
            test_results_file = os.path.join(RELEASE_FOLDER, f"{folder_name}_test_results_short_run_{osname}.txt")
            log.info(f"Running tests (short run) and saving results into {test_results_file}")
            with open(test_results_file, "wb") as out:
                po = subprocess.Popen(f"botan-test.exe".split(), stdout=out, stderr=out)
                po.wait()

            # Pack repository in zip
            log.info("Packing Botan repository in zip")
            with tempfile.TemporaryDirectory() as tmpdir:
                clone_dir = os.path.join(tmpdir, "Botan-CCN/")
                log.info("Cloning repository into temporary folder")
                subprocess.check_output(f"git clone {BOTAN_REPO_HTTPS} {clone_dir}".split())
                repo_zip = os.path.join(RELEASE_FOLDER, f"{folder_name}_Source_Repo.zip")
                log.info(f"Creating zip {repo_zip}")
                zipdir(clone_dir, repo_zip)
            log.info("DONE!")

        except subprocess.CalledProcessError as conf_exec:
            log.error("[Windows] error code {} {}".format(conf_exec.returncode, conf_exec.output))
            exit(0)

    # Linux.
    # Items: linux tar.gz, linux debug tar.gz, Handbook.zip, Reference_Guide.pdf, test_results_short_run.txt (linux)

    # Instructions in order to be able to generate the reference guide pdf in Linux
    #   sudo apt install python3-sphinx
    #   pip install sphinx-rtd-theme
    #   sudo apt install latexmk
    #   sudo apt install texlive-latex-extra texlive-fonts-extra
    elif sys.platform == "linux" or sys.platform == "linux2":
        log.info("Compile Target: Linux")
        try:
            osname = f"Lin{platform.release()}"
            # Compilation (debug)
            log.info("Configuring Botan-CCN project (with debug symbols)")
            subprocess.check_output(
                "python3 configure.py --module-policy=ccn --verbose --with-debug-info".split(),
                stderr=subprocess.DEVNULL)
            log.info("Compiling Botan-CCN project (with debug symbols)")
            subprocess.check_output(f"make -j{MAKE_NUM_JOBS_LIN}".split(), stderr=subprocess.DEVNULL)

            # Tar gz (debug)
            lin_deb_targz = os.path.join(RELEASE_FOLDER, f"{folder_name}_{osname}_debug.tar.gz")
            artifacts = ["botan", "botan-test", f"libbotan-{major}.a", f"libbotan-{major}.so",
                         f"libbotan-{major}.so.{minor}", f"libbotan-{major}.so.{minor}.{minor}.{patch}"]
            log.info(f"Compressing Botan-CCN artifacts (with debug symbols) into {lin_deb_targz}")
            targz_files_linux(artifacts, lin_deb_targz)
            log.info("Removing artifacts")
            subprocess.check_output(f"rm {' '.join(artifacts)}", shell=True, stderr=subprocess.DEVNULL)

            # Compilation (normal)
            log.info("Configuring Botan-CCN project (normal build)")
            subprocess.check_output("python3 configure.py --module-policy=ccn --verbose".split(),
                                    stderr=subprocess.DEVNULL)
            log.info("Compiling Botan-CCN project (normal build)")
            subprocess.check_output(f"make -j{MAKE_NUM_JOBS_LIN}".split(), stderr=subprocess.DEVNULL)

            # Tar gz (normal)
            log.info("Compressing Botan-CCN artifacts (normal build)")
            lin_targz = os.path.join(RELEASE_FOLDER, f"{folder_name}_{osname}.tar.gz")
            log.info(f"Compressing Botan-CCN artifacts (normal build) into {lin_targz}")
            targz_files_linux(artifacts, lin_targz)

            # Run tests (short run)
            test_results_file = os.path.join(RELEASE_FOLDER, f"{folder_name}_test_results_short_run_{osname}.txt")
            log.info(f"Running tests (short run) and saving results into {test_results_file}")
            with open(test_results_file, "wb") as out:
                os.environ["LD_LIBRARY_PATH"] = "."
                po = subprocess.Popen(f"./botan-test".split(), stdout=out, stderr=out)
                po.wait()

            # Documentation
            html_path = os.path.join(RELEASE_FOLDER, f"{folder_name}_Handbook.tar.gz")
            log.info(f"Compressing HTMLs into {html_path}")
            subprocess.check_output(
                f"tar -pczf {html_path} --exclude .doctrees --exclude .buildinfo build/docs/".split())
            log.info("Generating documentation artifacts")
            log.info("Reconfiguring project")
            subprocess.check_output(
                "python3 configure.py --module-policy=ccn --with-sphinx --with-pdf".split(),
                stderr=subprocess.DEVNULL)
            log.info("Generating docs")
            subprocess.check_output('python3 src/scripts/build_docs.py --build-dir=build'.split(),
                                    stderr=subprocess.STDOUT)
            pdf_path = os.path.join(RELEASE_FOLDER, f"{folder_name}_Reference_Guide.pdf")
            log.info(f"Relocating PDF to {pdf_path}")
            subprocess.check_output(f"mv build/docs/handbook/botan.pdf {pdf_path}".split(), stderr=subprocess.DEVNULL)
            log.info("DONE!")

        except subprocess.CalledProcessError as conf_exec:
            log.error("[Linux] error code {} {}".format(conf_exec.returncode, conf_exec.output))
            exit(0)

    # Mac.
    # Items: mac zip, mac debug zip, test_results_short_run.txt (mac)
    elif sys.platform == "darwin":
        log.info("Compile Target: Mac")
        try:
            osname = f"Mac{platform.release()}"
            # Compilation (debug)
            log.info("Configuring Botan-CCN project (with debug symbols)")
            subprocess.check_output(
                "python3 configure.py --module-policy=ccn --verbose --with-debug-info".split(),
                stderr=subprocess.DEVNULL)
            log.info("Compiling Botan-CCN project (with debug symbols)")
            subprocess.check_output(f"make -j{MAKE_NUM_JOBS_MAC}".split(), stderr=subprocess.DEVNULL)

            # Zip (debug)
            mac_deb_zip = os.path.join(RELEASE_FOLDER, f"{folder_name}_{osname}_debug.zip")
            artifacts = ["botan", "botan-test", f"libbotan-{major}.a", f"libbotan-{major}.dylib",
                         f"libbotan-{major}.{minor}.dylib", f"libbotan-{major}.{minor}.{minor}.{patch}.dylib"]
            log.info(f"Creating zip {mac_deb_zip}")
            zip_files(artifacts, mac_deb_zip)
            log.info("Removing artifacts")
            subprocess.check_output(f"rm {' '.join(artifacts)}", shell=True, stderr=subprocess.DEVNULL)

            # Compilation (normal)
            log.info("Configuring Botan-CCN project (normal build)")
            subprocess.check_output("python3 configure.py --module-policy=ccn --verbose".split(),
                                    stderr=subprocess.DEVNULL)
            log.info("Compiling Botan-CCN project (normal build)")
            subprocess.check_output(f"make -j{MAKE_NUM_JOBS_MAC}".split(), stderr=subprocess.DEVNULL)

            # Zip (normal)
            mac_zip = os.path.join(RELEASE_FOLDER, f"{folder_name}_{osname}.zip")
            log.info(f"Creating zip {mac_zip}")
            zip_files(artifacts, mac_zip)

            # Run tests (short run)
            test_results_file = os.path.join(RELEASE_FOLDER, f"{folder_name}_test_results_short_run_{osname}.txt")
            log.info(f"Running tests (short run) and saving results into {test_results_file}")
            with open(test_results_file, "wb") as out:
                os.environ["DYLD_LIBRARY_PATH"] = "."
                po = subprocess.Popen(f"./botan-test".split(), stdout=out, stderr=out)
                po.wait()
            log.info("DONE!")

        except subprocess.CalledProcessError as conf_exec:
            log.error("[Mac] error code {} {}".format(conf_exec.returncode, conf_exec.output))
            exit(0)
