import shutil
import tarfile
from pathlib import Path

from disk_image.analyzers.email.analyzer import EmailAnalyzer


class EmailAdapter:

    def __init__(self, case_output):

        self.case_output = Path(case_output)

    def process(self, evidence):

        input_dir = (
            self.case_output /
            "email_input"
        )

        output_dir = (
            self.case_output /
            "email_analysis"
        )

        input_dir.mkdir(
            parents=True,
            exist_ok=True
        )

        output_dir.mkdir(
            parents=True,
            exist_ok=True
        )

        source = Path(evidence.path)

        if source.is_file():

            if tarfile.is_tarfile(source):
                archive_root = input_dir / source.name.removesuffix(".tar.gz")
                archive_root.mkdir(parents=True, exist_ok=True)
                extracted_files = 0

                with tarfile.open(source, "r:*") as archive:
                    for member in archive:
                        member_name = member.name.replace("\\", "/")
                        parts = member_name.split("/")
                        if (
                            member_name.startswith("/")
                            or ".." in parts
                            or (parts and parts[0].endswith(":"))
                        ):
                            raise ValueError(
                                f"Unsafe path in email archive: {member.name}"
                            )

                        target = archive_root.joinpath(*[part for part in parts if part])
                        if not target.resolve().is_relative_to(archive_root.resolve()):
                            raise ValueError(
                                f"Unsafe path in email archive: {member.name}"
                            )

                        if member.isdir():
                            target.mkdir(parents=True, exist_ok=True)
                        elif member.isfile():
                            target.parent.mkdir(parents=True, exist_ok=True)
                            extracted = archive.extractfile(member)
                            if extracted is None:
                                continue

                            if not target.suffix:
                                target = target.with_name(target.name.rstrip(".") + ".eml")

                            with extracted, target.open("wb") as output_file:
                                shutil.copyfileobj(extracted, output_file)

                            extracted_files += 1
                            if extracted_files % 10000 == 0:
                                print(
                                    f"[EMAIL] Extracted {extracted_files:,} archive messages...",
                                    flush=True,
                                )

                print(
                    f"[EMAIL] Extracted {extracted_files:,} archive messages.",
                    flush=True,
                )
            else:
                shutil.copy2(
                    source,
                    input_dir / source.name
                )

        elif source.is_dir():

            shutil.copytree(
                source,
                input_dir / source.name,
                dirs_exist_ok=True
            )

        else:

            raise FileNotFoundError(
                f"Email evidence not found: {source}"
            )

        analyzer = EmailAnalyzer(
            input_dir,
            output_dir
        )

        analyzer.analyze()

        return {
            "evidence_id": evidence.evidence_id,
            "name": evidence.name,
            "type": "email",
            "status": "SUCCESS",
            "output": str(output_dir),
            "message": "Email analysis completed."
        }