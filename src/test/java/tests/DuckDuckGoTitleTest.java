package tests;

import browser.ChromeBrowser;
import org.testng.Assert;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;

public class DuckDuckGoTitleTest {
    private ChromeBrowser chrome;

    @BeforeMethod
    public void openGoogleChrome() {
        chrome = ChromeBrowser.open();
    }

    @Test
    public void pageTitleIsDuckDuckGo() {
        Assert.assertEquals(
                chrome.navigateToDuckDuckGo().title(),
                "DuckDuckGo - Protection. Privacy. Peace of mind.");
    }

    @AfterMethod(alwaysRun = true)
    public void closeGoogleChrome() {
        if (chrome != null) {
            chrome.quit();
        }
    }
}
