#!/usr/bin/env bash
# Publish wisp.techinpeace.com. Run each step only after the site owner says yes.
#
#   bash deploy/wisp/deploy.sh cert     Request the certificate. Prints the CNAME to add at GoDaddy.
#   bash deploy/wisp/deploy.sh stack    Create or update the bucket and CloudFront (after the cert is issued).
#   bash deploy/wisp/deploy.sh upload   Build and upload the page, then clear the cache.
#
# After "stack", add a GoDaddy CNAME: wisp -> the printed cloudfront.net name.
# Set GUMROAD_URL before "upload" to show the template download section.
set -euo pipefail

PROFILE="${AWS_PROFILE:-svc-ai-cowork-mcp}"
STACK="${STACK:-techinpeace-wisp}"
DOMAIN="${WISP_DOMAIN:-wisp.techinpeace.com}"
QUIZ_STACK="${QUIZ_STACK:-techinpeace-quiz}"
REGION="us-east-1"
AWS="aws --profile ${PROFILE} --region ${REGION}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "${ROOT}"

cert_arn() {
  ${AWS} acm list-certificates --certificate-statuses PENDING_VALIDATION ISSUED \
    --query "CertificateSummaryList[?DomainName=='${DOMAIN}'].CertificateArn | [0]" --output text
}
out() {
  ${AWS} cloudformation describe-stacks --stack-name "$1" \
    --query "Stacks[0].Outputs[?OutputKey=='$2'].OutputValue" --output text
}

case "${1:-}" in
  cert)
    ARN="$(cert_arn)"
    if [ -z "${ARN}" ] || [ "${ARN}" = "None" ]; then
      ARN="$(${AWS} acm request-certificate --domain-name "${DOMAIN}" --validation-method DNS --query CertificateArn --output text)"
      sleep 10
    fi
    echo "Certificate: ${ARN}"
    ${AWS} acm describe-certificate --certificate-arn "${ARN}" \
      --query "Certificate.{Status:Status,Name:DomainValidationOptions[0].ResourceRecord.Name,Value:DomainValidationOptions[0].ResourceRecord.Value}" --output table
    echo "Add that Name and Value as a CNAME at GoDaddy (Name without the trailing .techinpeace.com.)."
    ;;
  stack)
    ARN="$(cert_arn)"
    STATUS="$(${AWS} acm describe-certificate --certificate-arn "${ARN}" --query Certificate.Status --output text)"
    [ "${STATUS}" = "ISSUED" ] || { echo "Certificate is ${STATUS}. Add the GoDaddy CNAME from 'cert' and wait." >&2; exit 1; }
    QUIZ="$(out "${QUIZ_STACK}" ApiDomain)"
    [ -n "${QUIZ}" ] && [ "${QUIZ}" != "None" ] || { echo "Quiz API domain not found on ${QUIZ_STACK}" >&2; exit 1; }
    ${AWS} cloudformation deploy --stack-name "${STACK}" --template-file deploy/aws-static/template-wisp.yaml \
      --parameter-overrides "WispDomain=${DOMAIN}" "CertificateArn=${ARN}" "QuizApiDomain=${QUIZ}" --no-fail-on-empty-changeset
    echo "Add a GoDaddy CNAME: wisp -> $(out "${STACK}" DistributionDomainName)"
    ;;
  upload)
    npm test >/dev/null || { echo "Tests failed; not uploading." >&2; exit 1; }
    BUCKET="$(out "${STACK}" SiteBucketName)"; DIST="$(out "${STACK}" DistributionId)"
    case "${BUCKET}" in techinpeace.com|""|None|*staging*) echo "Refusing: bucket '${BUCKET}' is not the WISP bucket" >&2; exit 1;; esac
    BUILD="$(mktemp -d)"; trap 'rm -rf "${BUILD}"' EXIT
    node deploy/wisp/build.mjs "${BUILD}"
    for f in "${BUILD}"/*; do
      name="$(basename "$f")"; cache="public, max-age=86400"
      case "$name" in
        *.html) ct="text/html; charset=utf-8"; cache="no-cache, must-revalidate";;
        *.js) ct="application/javascript"; cache="no-cache, must-revalidate";;
        *.css) ct="text/css; charset=utf-8"; cache="no-cache, must-revalidate";;
        *.svg) ct="image/svg+xml";; *.png) ct="image/png";; *.txt) ct="text/plain; charset=utf-8";;
        *) echo "Unknown file type: $name" >&2; exit 1;;
      esac
      ${AWS} s3 cp "$f" "s3://${BUCKET}/${name}" --content-type "$ct" --cache-control "$cache" --only-show-errors
      echo "  ${name}"
    done
    ${AWS} cloudfront create-invalidation --distribution-id "${DIST}" --paths "/*" --query 'Invalidation.Id' --output text
    echo "Live at: $(out "${STACK}" SiteUrl)"
    ;;
  *) sed -n '2,10p' "$0"; exit 1;;
esac
