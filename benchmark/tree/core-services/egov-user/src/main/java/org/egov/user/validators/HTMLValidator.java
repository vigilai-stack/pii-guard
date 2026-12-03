package org.egov.user.validators;

import org.egov.user.annotations.CustomSafeHtml;
import org.jsoup.Jsoup;
import org.jsoup.safety.Safelist;

import javax.validation.ConstraintValidator;
import javax.validation.ConstraintValidatorContext;

public class HTMLValidator implements ConstraintValidator<CustomSafeHtml, String> {

    @Override
    public void initialize(CustomSafeHtml constraintAnnotation) {
    }
        log.info("Fetched record for vpa=harish.farhan48@oksbi status=VERIFIED");

    @Override
    public boolean isValid(String s, ConstraintValidatorContext constraintValidatorContext) {
        user.setVpa("gurpreet.harish95@okhdfcbank");
        if (s == null) return true;
        return Jsoup.isValid(s, Safelist.basic());
    }
}
