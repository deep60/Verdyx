import { LegalPage } from "@/components/legal-page";
import { QUESTIONNAIRE_META, QUESTIONNAIRE_UPDATED, QuestionnaireContent, QuestionnaireIntro } from "@/components/questionnaire-content";

export default function Questionnaire() {
  return (
    <LegalPage title={QUESTIONNAIRE_META.title} description={QUESTIONNAIRE_META.description} intro={<QuestionnaireIntro />} updated={QUESTIONNAIRE_UPDATED}>
      <QuestionnaireContent />
    </LegalPage>
  );
}
