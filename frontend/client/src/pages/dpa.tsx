import { LegalPage } from "@/components/legal-page";
import { DPA_META, DPA_UPDATED, DpaContent, DpaIntro } from "@/components/dpa-content";

export default function Dpa() {
  return (
    <LegalPage title={DPA_META.title} description={DPA_META.description} intro={<DpaIntro />} updated={DPA_UPDATED}>
      <DpaContent />
    </LegalPage>
  );
}
