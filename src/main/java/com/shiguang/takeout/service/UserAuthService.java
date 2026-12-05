package com.shiguang.takeout.service;

import com.shiguang.takeout.common.BusinessException;
import com.shiguang.takeout.common.JwtUtil;
import com.shiguang.takeout.dto.UserLoginDTO;
import com.shiguang.takeout.entity.User;
import com.shiguang.takeout.mapper.UserMapper;
import com.shiguang.takeout.vo.UserLoginVO;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.util.Random;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 用户端登录：手机号 + 短信验证码
 *
 * 这个类是全篇最值得看的一段代码：注册和登录被合并成了同一个方法。
 *
 * 为什么可以合并？
 *   手机号 + 验证码的方式里，「能不能证明这个手机号是你的」这一步，
 *   登录和注册是完全一样的。既然已经验证过了，就没必要再让用户填一次表单。
 *
 * 流程：
 *   验证码对不对 → 按手机号查人 → 查不到就插入 → 签发令牌
 */
@Service
@Slf4j
@RequiredArgsConstructor
public class UserAuthService {

    private final UserMapper userMapper;
    private final JwtUtil jwtUtil;

    /** 验证码暂存：phone -> code。真实项目应换 Redis 并设 5 分钟过期 */
    private final ConcurrentHashMap<String, String> codeStore = new ConcurrentHashMap<>();

    /**
     * 发送验证码
     *
     * 生成 6 位随机数，打印到控制台代替发短信，不返回给前端。
     * 真实项目应：调用短信服务商接口发出去 + 存 Redis 设 5 分钟过期 + 频率限制。
     */
    public String sendCode(String phone) {
        if (phone == null || !phone.matches("^1[3-9]\\d{9}$")) {
            throw new BusinessException("手机号格式不正确");
        }
        String code = String.format("%06d", new Random().nextInt(1000000));
        codeStore.put(phone, code);
        // 代替发短信：开发时在控制台看验证码
        log.info("[短信模拟] 验证码已发送至 {}：{}", phone, code);
        return "";
    }

    /**
     * 登录 / 注册
     */
    public UserLoginVO login(UserLoginDTO dto) {
        // ① 校验验证码：从暂存取出并一次性消费（防止重放）
        String expected = codeStore.remove(dto.getPhone());
        if (expected == null || !expected.equals(dto.getCode())) {
            throw new BusinessException("验证码不正确");
        }

        // ② 按手机号查人
        User user = userMapper.getByPhone(dto.getPhone());
        boolean isNew = false;

        // ③ 查不到 —— 这就是新用户，就地完成注册
        if (user == null) {
            user = new User();
            user.setPhone(dto.getPhone());
            // 昵称自动生成：食光用户 + 手机后四位，例如「食光用户1111」
            user.setName("食光用户" + dto.getPhone().substring(7));
            userMapper.insert(user);
            isNew = true;
        }

        // ④ 签发用户端令牌（用 user-secret，管理端接口验不过）
        String token = jwtUtil.createUserToken(user.getId());
        return new UserLoginVO(token, user.getId(), user.getPhone(), user.getName(), isNew);
    }

    public User getById(Long id) {
        return userMapper.getById(id);
    }
}
