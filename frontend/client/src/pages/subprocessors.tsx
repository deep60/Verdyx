import { LegalPage } from "@/components/legal-page";
import { SUBPROCESSORS_META, SubprocessorsContent, SubprocessorsIntro } from "@/components/subprocessors-content";
import { SUBPROCESSORS_UPDATED } from "@/lib/subprocessors";

export default function Subprocessors() {
  return (
    <LegalPage title={SUBPROCESSORS_META.title} description={SUBPROCESSORS_META.description} intro={<SubprocessorsIntro />} updated={SUBPROCESSORS_UPDATED}>
      <SubprocessorsContent />
    </LegalPage>
  );
}
