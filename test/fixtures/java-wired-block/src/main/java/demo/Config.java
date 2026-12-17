package demo;

import com.xtarwall.xdefend.Mode;
import com.xtarwall.xdefend.Options;
import com.xtarwall.xdefend.XDefend;
import com.xtarwall.xdefend.servlet.XDefendFilter;
import org.springframework.boot.web.servlet.FilterRegistrationBean;

public class Config {
  FilterRegistrationBean<XDefendFilter> xdefend() {
    var f = new XDefendFilter(XDefend.create(new Options().mode(Mode.BLOCK)));
    return new FilterRegistrationBean<>(f);
  }
}
