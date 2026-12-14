"""File and maintenance operations."""
import os
import shutil
import subprocess


def archive_folder(folder_name):
    os.system(f"tar -czf /backups/{folder_name}.tgz /data/{folder_name}")


def ping_host(host):
    result = subprocess.run("ping -c 1 " + host, shell=True, capture_output=True)
    return result.returncode == 0


def list_backups():
    # safe: argument list without shell, must not be reported
    return subprocess.run(["ls", "/backups"], capture_output=True, text=True).stdout


def read_manifest(path):
    handle = open(path)
    return handle.read().splitlines()


def read_settings_file(path):
    with open(path) as fh:
        return fh.read()
